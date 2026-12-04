#!/usr/bin/env python3
"""Export scoped Ammo field fragments without requiring an existing host Ammo row.

An existing host row can witness a class/secondary projection without becoming
the target Ammo identity. Fragments remain separate from complete records and
from allocation, native table registration, and the initializer's other inputs.
"""
from __future__ import annotations

import argparse
import json
import math
import struct
from pathlib import Path

from convert_cmbs_primary_ammo_slots import (
    _class_secondary_primary_pair, _descriptor_binding_with_primary_effect_scope,
    _model_counter_consumer_evidence, _model_counter_pair, _name_normalization_evidence,
    consumer_rule,
)
from inspect_primary_ammo_candidate_dependencies import load_rows, read_json, u32
from export_ammo_records import normalize_ammo_rows

ROOT = Path(__file__).resolve().parents[1]


def _zero_model_constructor_evidence(root: Path, side: str, rule: dict,
                                    constructor: dict) -> dict:
    """Validate the captured zero-selector path and its local Ammo-row domain."""
    expected_program = "cmbs_unpacked.exe" if side == "source" else "CM Shock Force 2.exe"
    expected_entry = "005bb320" if side == "source" else "005b5190"
    expected_guard = ({"005bb362": "MOV EAX,dword ptr [EAX + 0xc04844]",
                      "005bb368": "TEST EAX,EAX", "005bb36a": "JZ 0x005bb488"}
                     if side == "source" else
                     {"005b51d2": "MOV EAX,dword ptr [EAX + 0xc02994]",
                      "005b51d8": "TEST EAX,EAX", "005b51da": "JZ 0x005b52f8"})
    expected_zero, expected_ret = (("005bb488", "005bb4a4") if side == "source"
                                   else ("005b52f8", "005b5314"))
    ref = rule.get("zero_model_guard_evidence_ref")
    if not isinstance(ref, str):
        raise ValueError(f"{side}: missing zero-model constructor capture reference")
    path = Path(ref)
    if not path.is_absolute():
        path = root / path
    doc = read_json(path)
    function = doc.get("function", {})
    if (doc.get("program") != expected_program or doc.get("view") != "full-v1"
            or function.get("status") != "captured"
            or function.get("entry", "").lower() != expected_entry
            or function.get("decompile_completed") is not True
            or function.get("listing_truncated") is not False
            or function.get("listing_instruction_count") != len(function.get("listing", []))):
        raise ValueError(f"{side}: zero-model constructor capture is incomplete or mismatched")
    listing = {item.get("address", "").lower(): item.get("text", "")
               for item in function["listing"]}
    if rule.get("zero_model_guard_sites") != expected_guard or any(
            listing.get(address) != instruction for address, instruction in expected_guard.items()):
        raise ValueError(f"{side}: zero-model guard does not match the captured native Listing")
    branch_target = expected_guard[next(reversed(expected_guard))].split()[-1].lower()
    if branch_target != "0x" + expected_zero or listing.get(expected_zero) != "XOR EAX,EAX":
        raise ValueError(f"{side}: zero-selector branch does not reach XOR EAX,EAX")
    if listing.get(expected_ret) != "RET":
        raise ValueError(f"{side}: zero-selector cleanup path lacks the captured RET")
    ordered_addresses = [item["address"].lower() for item in function["listing"]]
    start_pos, ret_pos = ordered_addresses.index(expected_zero), ordered_addresses.index(expected_ret)
    if ret_pos < start_pos:
        raise ValueError(f"{side}: malformed zero-selector return path order")
    return_instructions = [{"address": item["address"], "instruction": item["text"]}
                           for item in function["listing"][start_pos:ret_pos + 1]]
    domain = constructor.get("input_ammo_id_domain", {})
    if (constructor.get("constructor_entry", "").lower() != expected_entry
            or constructor.get("ammo_row_stride_bytes") != 108
            or constructor.get("model_selector_offset_bytes") != 0x54
            or domain.get("minimum_inclusive") != 1
            or type(domain.get("maximum_inclusive")) is not int
            or domain.get("zero_index_rejected") is not True
            or domain.get("appended_native_rows_accepted_without_consumer_change") is not False):
        raise ValueError(f"{side}: constructor Ammo input domain evidence is incomplete")
    try:
        capture_ref = path.relative_to(root).as_posix()
    except ValueError:
        capture_ref = path.as_posix()
    return {
        "program": expected_program,
        "constructor_entry": expected_entry,
        "constructor_listing_ref": capture_ref + "#/function/listing",
        "constructor_decompile_ref": capture_ref + "#/function/decompiled_code",
        "selector_guard_sites": expected_guard,
        "zero_branch_target": expected_zero,
        "zero_return_path_sites": {
            "zero_result_setup": {"address": expected_zero, "instruction": listing[expected_zero]},
            "return": {"address": expected_ret, "instruction": listing[expected_ret]},
            "instructions_through_return": return_instructions,
            "native_zero_result_setup_verified": True,
        },
        "input_ammo_id_domain": {
            "minimum_inclusive": domain["minimum_inclusive"],
            "maximum_inclusive": domain["maximum_inclusive"],
            "guard_sites": domain["guard_sites"],
            "domain_scope": domain["scope"],
            "this_constructor_has_no_selector_table_lookup_on_zero": True,
        },
    }


def _ammo_plus28_pow_input_evidence(root: Path) -> dict:
    """Validate the paired captured +0x28 float input projection only."""
    captures = {
        "source": {
            "program": "cmbs_unpacked.exe",
            "entry": "005bb220",
            "path": ".tmp/toolchain-batch148-ammo-scalar-link-consumers/results/cmbs/functions/005bb220_full-v1.json",
            "anchors": {
                "row_index_stride": ("005bb24e", "IMUL EDI,dword ptr [EBP + 0x10],0x6c"),
                "ammo_plus28_float_load": ("005bb260", "MOVSS XMM0,dword ptr [EDI + 0xc04818]"),
                "float32_to_float64": ("005bb268", "CVTPS2PD XMM0,XMM0"),
                "pow_input_call": ("005bb26b", "CALL 0x0099fb22"),
                "pow_exponent_load": ("005bb252", "MOVSD XMM1,qword ptr [0x00baf258]"),
                "post_call_float_roundtrip": ("005bb277", "CVTSD2SS XMM0,XMM0"),
                "post_call_float64_extension": ("005bb27b", "CVTSS2SD XMM0,XMM0"),
                "post_call_scale": ("005bb27f", "MULSD XMM0,qword ptr [0x00baf850]"),
            },
            "row_base": "00c047f0",
            "ammo_plus28_ea": "00c04818",
        },
        "target": {
            "program": "CM Shock Force 2.exe",
            "entry": "005b5090",
            "path": ".tmp/toolchain-batch148-ammo-scalar-link-consumers/results/cmsf2/functions/005b5090_full-v1.json",
            "anchors": {
                "row_index_stride": ("005b50be", "IMUL EDI,dword ptr [EBP + 0x10],0x6c"),
                "ammo_plus28_float_load": ("005b50d0", "MOVSS XMM0,dword ptr [EDI + 0xc02968]"),
                "float32_to_float64": ("005b50d8", "CVTPS2PD XMM0,XMM0"),
                "pow_input_call": ("005b50db", "CALL 0x00997282"),
                "pow_exponent_load": ("005b50c2", "MOVSD XMM1,qword ptr [0x00bacc78]"),
                "post_call_float_roundtrip": ("005b50e7", "CVTSD2SS XMM0,XMM0"),
                "post_call_float64_extension": ("005b50eb", "CVTSS2SD XMM0,XMM0"),
                "post_call_scale": ("005b50ef", "MULSD XMM0,qword ptr [0x00bad280]"),
            },
            "row_base": "00c02940",
            "ammo_plus28_ea": "00c02968",
        },
    }
    captures_out = {}
    for side, expected in captures.items():
        path = root / expected["path"]
        doc = read_json(path)
        function = doc.get("function", {})
        if (doc.get("program") != expected["program"] or doc.get("view") != "full-v1"
                or function.get("status") != "captured"
                or function.get("entry", "").lower() != expected["entry"]
                or function.get("listing_truncated") is not False
                or function.get("listing_instruction_count") != 65
                or len(function.get("listing", [])) != 65):
            raise ValueError(f"{side}: Ammo +0x28 pow-input Listing capture is incomplete or mismatched")
        listing = {item.get("address", "").lower(): item.get("text", "")
                   for item in function["listing"]}
        sites = {}
        for label, (address, instruction) in expected["anchors"].items():
            if listing.get(address) != instruction:
                raise ValueError(f"{side}: Ammo +0x28 native anchor mismatch at {address}")
            sites[label] = {"address": address, "instruction": instruction}
        row_base = int(expected["row_base"], 16)
        field_ea = int(expected["ammo_plus28_ea"], 16)
        if field_ea - row_base != 0x28:
            raise ValueError(f"{side}: captured Ammo +0x28 address does not match row base")
        try:
            capture_ref = path.relative_to(root).as_posix()
        except ValueError:
            capture_ref = path.as_posix()
        captures_out[side] = {
            "program": expected["program"], "entry": expected["entry"],
            "listing_ref": capture_ref + "#/function/listing",
            "listing_instruction_count": 65, "listing_truncated": False,
            "ammo_row_stride_bytes": 0x6c, "ammo_row_base": expected["row_base"],
            "ammo_plus28_effective_address": expected["ammo_plus28_ea"],
            "ammo_plus28_offset_bytes": 0x28, "sites": sites,
        }

    constants = {
        "source_exponent": {
            "path": ".tmp/toolchain-batch149-ammo-scalar-input-constants/results/cmbs/tasks/source-ammo-pow-exponent.json",
            "task_id": "source-ammo-pow-exponent", "program": "cmbs_unpacked.exe",
            "address": "00baf258", "raw_hex": "000000403333d33f",
        },
        "target_exponent": {
            "path": ".tmp/toolchain-batch149-ammo-scalar-input-constants/results/cmsf2/tasks/host-ammo-pow-exponent.json",
            "task_id": "host-ammo-pow-exponent", "program": "CM Shock Force 2.exe",
            "address": "00bacc78", "raw_hex": "000000403333d33f",
        },
        "source_scale": {
            "path": ".tmp/toolchain-batch149-ammo-scalar-input-constants/results/cmbs/tasks/source-ammo-pow-scale.json",
            "task_id": "source-ammo-pow-scale", "program": "cmbs_unpacked.exe",
            "address": "00baf850", "raw_hex": "333333333333fb3f",
        },
        "target_scale": {
            "path": ".tmp/toolchain-batch149-ammo-scalar-input-constants/results/cmsf2/tasks/host-ammo-pow-scale.json",
            "task_id": "host-ammo-pow-scale", "program": "CM Shock Force 2.exe",
            "address": "00bad280", "raw_hex": "333333333333fb3f",
        },
    }
    constant_out = {}
    for label, expected in constants.items():
        path = root / expected["path"]
        doc = read_json(path)
        if (doc.get("schema") != "native-evidence-task-result-v1"
                or doc.get("task_id") != expected["task_id"]
                or doc.get("program") != expected["program"]
                or doc.get("kind") != "exact_read" or doc.get("status") != "captured"
                or doc.get("address", "").lower() != expected["address"]
                or doc.get("read_length_bytes") != 8 or doc.get("bytes_read") != 8
                or doc.get("read_status") != "complete"
                or doc.get("completeness") != "complete"
                or doc.get("raw_hex", "").lower() != expected["raw_hex"]
                or doc.get("memory_block_at_read_start", {}).get("read_range_within_block") is not True):
            raise ValueError(f"{label}: exact native Ammo scalar constant evidence is incomplete or mismatched")
        try:
            capture_ref = path.relative_to(root).as_posix()
        except ValueError:
            capture_ref = path.as_posix()
        raw = bytes.fromhex(doc["raw_hex"])
        constant_out[label] = {
            "capture_ref": capture_ref,
            "task_id": expected["task_id"], "program": expected["program"],
            "address": expected["address"], "width_bytes": 8,
            "raw_hex": raw.hex(), "float64_value": struct.unpack("<d", raw)[0],
        }
    if (constant_out["source_exponent"]["raw_hex"] != constant_out["target_exponent"]["raw_hex"]
            or constant_out["source_scale"]["raw_hex"] != constant_out["target_scale"]["raw_hex"]):
        raise ValueError("paired Ammo pow exponent/scale constants differ")
    return {
        "scope": "source Ammo +0x28 finite float32 raw-bit preservation as the captured pow-input field only",
        "source_value_is_not_normalized_to_host_candidate": True,
        "source_target_pow_input_pipeline": captures_out,
        "paired_pow_constants": constant_out,
        "paired_constants_raw_equal": True,
        "unproved": [
            "owner fields (+0x58 source / +0x50 target), lookup-table branches, and other Ammo consumers",
            "external CALL target implementation or runtime execution",
            "complete Ammo-record, Ammo-identity, key, descriptor, or runtime equivalence",
        ],
    }


def _ammo_plus2c_conditional_evidence(root: Path, plan: dict) -> tuple[dict, dict[int, int]]:
    """Validate the local descriptor discriminator and direct Ammo +0x2C path."""
    if (plan.get("schema") != "aio.ammo.physical-descriptor-plans.v1"
            or plan.get("source_title") != "CMBS"
            or plan.get("target_title") != "CMSF2"
            or plan.get("runtime_ready") is not False):
        raise ValueError("expected canonical inactive Ammo physical descriptor plan")
    physical = plan.get("native_evidence", {}).get("CMBS", {})
    if (physical.get("physical_origin", "").lower() != "00af1890"
            or physical.get("captured_records") != 40
            or physical.get("capacity") != "UNKNOWN; bounded to source-referenced IDs, not a table capacity claim"):
        raise ValueError("source physical descriptor capture origin/count/capacity scope mismatch")
    stride = 0x4c
    if any(row.get("physical_record_bytes") != stride for row in plan.get("rows", [])):
        raise ValueError("canonical physical descriptor plan has an unexpected row stride")
    capture_path = Path(physical.get("exact_capture_ref", ""))
    if not capture_path.is_absolute():
        capture_path = root / capture_path
    capture = read_json(capture_path)
    raw_hex = physical.get("raw_hex", "")
    if (capture.get("schema") != "native-evidence-task-result-v1"
            or capture.get("task_id") != "source-descriptor-physical-candidate"
            or capture.get("program") != "cmbs_unpacked.exe"
            or capture.get("kind") != "exact_read" or capture.get("status") != "captured"
            or capture.get("address", "").lower() != "00af1890"
            or capture.get("read_length_bytes") != physical["captured_records"] * stride
            or capture.get("bytes_read") != physical["captured_records"] * stride
            or capture.get("read_status") != "complete"
            or capture.get("completeness") != "complete"
            or capture.get("raw_hex", "").lower() != raw_hex.lower()
            or len(bytes.fromhex(raw_hex)) != physical["captured_records"] * stride):
        raise ValueError("canonical CMBS physical descriptor bytes disagree with their exact capture")
    table = bytes.fromhex(raw_hex)
    source_discriminators = {}
    for index in range(physical["captured_records"]):
        row = table[index * stride:(index + 1) * stride]
        # Confirm the captured physical-row coordinate; do not extrapolate this
        # 40-record slice into a native table-capacity claim.
        if len(row) == stride and u32(row, 0) == index:
            source_discriminators[index] = u32(row, 8)

    sides = {
        "source": {
            "program": "cmbs_unpacked.exe", "entry": "006efdc0",
            "path": ".tmp/toolchain-batch148-ammo-scalar-link-consumers/results/cmbs/functions/006efdc0_full-v1.json",
            "anchors": {
                "ammo_index_times_stride": ("006efdd5", "IMUL ESI,EBX,0x6c"),
                "ammo_row_base": ("006efdd8", "ADD ESI,0xc047f0"),
                "ammo_descriptor_index_times_stride": ("006efdde", "IMUL EAX,dword ptr [ESI + 0x14],0x4c"),
                "descriptor_physical_plus8_load": ("006efde2", "MOV EAX,dword ptr [EAX + 0xaf1898]"),
                "not_type17_branch": ("006efde8", "CMP EAX,0x11"),
                "not_type17_branch_target": ("006efdeb", "JNZ 0x006efe03"),
                "direct_ammo_plus2c_load": ("006efe03", "MOVSS XMM0,dword ptr [ESI + 0x2c]"),
                "type6_branch": ("006efe08", "CMP EAX,0x6"),
                "skip_type6_multiplier": ("006efe0b", "JNZ 0x006efe15"),
                "type6_multiplier": ("006efe0d", "MULSS XMM0,dword ptr [0x00baefd8]"),
                "type17_child_index_times_stride": ("006efded", "IMUL EAX,dword ptr [ESI + 0x48],0x6c"),
                "type17_child_ammo_plus2c_load": ("006efdf9", "MULSS XMM0,dword ptr [EAX + 0xc0481c]"),
                "type17_parent_integer_plus4c_load": ("006efdf1", "MOVD XMM0,dword ptr [ESI + 0x4c]"),
            },
            "descriptor_base": "00af1890", "descriptor_plus8_ea": "00af1898",
            "ammo_base": "00c047f0", "ammo_plus14_ea": "00c04804",
            "ammo_plus2c_ea": "00c0481c",
        },
        "target": {
            "program": "CM Shock Force 2.exe", "entry": "006e7890",
            "path": ".tmp/toolchain-batch148-ammo-scalar-link-consumers/results/cmsf2/functions/006e7890_full-v1.json",
            "anchors": {
                "ammo_index_times_stride": ("006e78a5", "IMUL ESI,EBX,0x6c"),
                "ammo_row_base": ("006e78a8", "ADD ESI,0xc02940"),
                "ammo_descriptor_index_times_stride": ("006e78ae", "IMUL EAX,dword ptr [ESI + 0x14],0x4c"),
                "descriptor_physical_plus8_load": ("006e78b2", "MOV EAX,dword ptr [EAX + 0xadae08]"),
                "not_type17_branch": ("006e78b8", "CMP EAX,0x11"),
                "not_type17_branch_target": ("006e78bb", "JNZ 0x006e78d3"),
                "direct_ammo_plus2c_load": ("006e78d3", "MOVSS XMM0,dword ptr [ESI + 0x2c]"),
                "type6_branch": ("006e78d8", "CMP EAX,0x6"),
                "skip_type6_multiplier": ("006e78db", "JNZ 0x006e78e5"),
                "type6_multiplier": ("006e78dd", "MULSS XMM0,dword ptr [0x00bac9f8]"),
                "type17_child_index_times_stride": ("006e78bd", "IMUL EAX,dword ptr [ESI + 0x48],0x6c"),
                "type17_child_ammo_plus2c_load": ("006e78c9", "MULSS XMM0,dword ptr [EAX + 0xc0296c]"),
                "type17_parent_integer_plus4c_load": ("006e78c1", "MOVD XMM0,dword ptr [ESI + 0x4c]"),
            },
            "descriptor_base": "00adae00", "descriptor_plus8_ea": "00adae08",
            "ammo_base": "00c02940", "ammo_plus14_ea": "00c02954",
            "ammo_plus2c_ea": "00c0296c",
        },
    }
    function_evidence = {}
    for side, expected in sides.items():
        path = root / expected["path"]
        doc = read_json(path)
        function = doc.get("function", {})
        if (doc.get("program") != expected["program"] or doc.get("view") != "full-v1"
                or function.get("status") != "captured"
                or function.get("entry", "").lower() != expected["entry"]
                or function.get("listing_truncated") is not False
                or function.get("listing_instruction_count") != 119
                or len(function.get("listing", [])) != 119):
            raise ValueError(f"{side}: Ammo +0x2C descriptor-branch Listing capture is incomplete")
        listing = {item.get("address", "").lower(): item.get("text", "")
                   for item in function["listing"]}
        sites = {}
        for label, (address, instruction) in expected["anchors"].items():
            if listing.get(address) != instruction:
                raise ValueError(f"{side}: Ammo +0x2C branch anchor mismatch at {address}")
            sites[label] = {"address": address, "instruction": instruction}
        if (int(expected["descriptor_plus8_ea"], 16)
                - int(expected["descriptor_base"], 16) != 8
                or int(expected["ammo_plus14_ea"], 16)
                - int(expected["ammo_base"], 16) != 0x14
                or int(expected["ammo_plus2c_ea"], 16)
                - int(expected["ammo_base"], 16) != 0x2c):
            raise ValueError(f"{side}: Ammo/descriptor physical offsets do not match native operands")
        try:
            capture_ref = path.relative_to(root).as_posix()
        except ValueError:
            capture_ref = path.as_posix()
        function_evidence[side] = {
            "program": expected["program"], "entry": expected["entry"],
            "listing_ref": capture_ref + "#/function/listing",
            "listing_instruction_count": 119, "listing_truncated": False,
            "ammo_row_stride_bytes": 0x6c, "descriptor_row_stride_bytes": stride,
            "ammo_base": expected["ammo_base"], "ammo_plus14_ea": expected["ammo_plus14_ea"],
            "ammo_plus2c_ea": expected["ammo_plus2c_ea"],
            "descriptor_base": expected["descriptor_base"],
            "descriptor_plus8_ea": expected["descriptor_plus8_ea"],
            "sites": sites,
        }

    scale_specs = {
        "source": (".tmp/toolchain-batch149-ammo-scalar-input-constants/results/cmbs/tasks/source-ammo-descriptor-kind6-scale.json",
                   "source-ammo-descriptor-kind6-scale", "cmbs_unpacked.exe", "00baefd8"),
        "target": (".tmp/toolchain-batch149-ammo-scalar-input-constants/results/cmsf2/tasks/host-ammo-descriptor-kind6-scale.json",
                   "host-ammo-descriptor-kind6-scale", "CM Shock Force 2.exe", "00bac9f8"),
    }
    scale_evidence = {}
    for side, (relative, task_id, program, address) in scale_specs.items():
        path = root / relative
        doc = read_json(path)
        if (doc.get("schema") != "native-evidence-task-result-v1"
                or doc.get("task_id") != task_id or doc.get("program") != program
                or doc.get("kind") != "exact_read" or doc.get("status") != "captured"
                or doc.get("address", "").lower() != address
                or doc.get("read_length_bytes") != 4 or doc.get("bytes_read") != 4
                or doc.get("read_status") != "complete" or doc.get("completeness") != "complete"
                or doc.get("raw_hex", "").lower() != "713daa3f"):
            raise ValueError(f"{side}: descriptor type-6 multiplier exact read is incomplete or mismatched")
        try:
            capture_ref = path.relative_to(root).as_posix()
        except ValueError:
            capture_ref = path.as_posix()
        scale_evidence[side] = {
            "capture_ref": capture_ref, "task_id": task_id, "program": program,
            "address": address, "width_bytes": 4, "raw_hex": doc["raw_hex"].lower(),
            "float32_value": struct.unpack("<f", bytes.fromhex(doc["raw_hex"]))[0],
        }
    if scale_evidence["source"]["raw_hex"] != scale_evidence["target"]["raw_hex"]:
        raise ValueError("source/target descriptor type-6 multiplier bits differ")

    try:
        capture_ref = capture_path.relative_to(root).as_posix()
    except ValueError:
        capture_ref = capture_path.as_posix()
    metadata = {
        "scope": "conditional source Ammo +0x2C finite float32 raw-bit preservation for the captured non-type-17 direct branch only",
        "source_physical_descriptor_capture_ref": capture_ref,
        "source_physical_descriptor_raw_ref": "db/derived/equipment/ammo_physical_descriptor_plans.json#/native_evidence/CMBS/raw_hex",
        "source_physical_descriptor_origin": "00af1890",
        "source_physical_descriptor_capture_records": physical["captured_records"],
        "source_physical_descriptor_row_stride_bytes": stride,
        "source_physical_descriptor_capacity": "unknown; capture slice only",
        "source_discriminator_offset_bytes": 8,
        "source_ammo_descriptor_index_offset_bytes": 0x14,
        "direct_branch_discriminator_excludes": 0x11,
        "type6_scale": scale_evidence,
        "type6_scale_raw_equal_across_titles": True,
        "paired_consumer_evidence": function_evidence,
        "target_guard_template": {
            "target_ammo_descriptor_index_offset_bytes": 0x14,
            "target_physical_descriptor_discriminator_offset_bytes": 8,
            "required_target_discriminator_equals_source": True,
            "target_ammo_index_assigned": False,
            "target_descriptor_index_assigned": False,
            "descriptor_dependency_resolved": False,
        },
        "type17_alternative": "does not project parent Ammo +0x2C; branch reads parent +0x4C and child Ammo (+0x48 index * 0x6C) +0x2C",
        "complete_descriptor_identity_and_other_consumers_proved": False,
    }
    return metadata, source_discriminators


def _ammo_plus68_startup_cache_evidence(root: Path) -> dict:
    """Validate only the paired inlined +0x68 Ammo initialization loop."""
    captures = {
        "source": {
            "program": "cmbs_unpacked.exe", "base": 0x00C047F0, "rows": 570,
            "entry": "0073d300", "first_address": "0073d91e",
            "prefix_path": ".tmp/toolchain-batch156-ammo-constructor-cache-loop/results/cmbs/tasks/source-ammo-constructor-cache-loop.json",
            "suffix_path": ".tmp/toolchain-batch157-ammo-constructor-cache-loop-suffix/results/cmbs/tasks/source-ammo-constructor-cache-loop-suffix.json",
            "constant_path": ".tmp/toolchain-batch156-ammo-constructor-cache-loop/results/cmbs/tasks/source-ammo-constructor-cache-constant.json",
            "constant_address": "00bafd90", "start": 0x00C0488C, "end": 0x00C13898,
            "merge": "0073d945", "loop": "0073d930",
            "prefix": [
                ("0073d91e", "MOVSD XMM1,qword ptr [0x00bafd90]", "f20f100d90fdba00"),
                ("0073d926", "MOV EAX,0xc0488c", "b88c48c000"),
                ("0073d92b", "NOP dword ptr [EAX + EAX*0x1]", "0f1f440000"),
                ("0073d930", "CMP dword ptr [EAX],0xb", "83380b"),
                ("0073d933", "MOVSS XMM0,dword ptr [EAX + -0x14]", "f30f1040ec"),
                ("0073d938", "JNZ 0x0073d945", "750b"),
            ],
            "suffix": [
                ("0073d93a", "CVTPS2PD XMM0,XMM0", "0f5ac0"),
                ("0073d93d", "ADDSD XMM0,XMM1", "f20f58c1"),
                ("0073d941", "CVTPD2PS XMM0,XMM0", "660f5ac0"),
                ("0073d945", "MULSS XMM0,XMM0", "f30f59c0"),
                ("0073d949", "DIVSS XMM0,dword ptr [EAX + -0x8]", "f30f5e40f8"),
                ("0073d94e", "MOVSS dword ptr [EAX + 0x38],XMM0", "f30f114038"),
                ("0073d953", "ADD EAX,0x6c", "83c06c"),
                ("0073d956", "CMP EAX,0xc13898", "3d9838c100"),
                ("0073d95b", "JL 0x0073d930", "7cd3"),
            ],
        },
        "target": {
            "program": "CM Shock Force 2.exe", "base": 0x00C02940, "rows": 593,
            "entry": "007355b0", "first_address": "00735abf",
            "prefix_path": ".tmp/toolchain-batch156-ammo-constructor-cache-loop/results/cmsf2/tasks/host-ammo-constructor-cache-loop.json",
            "suffix_path": ".tmp/toolchain-batch157-ammo-constructor-cache-loop-suffix/results/cmsf2/tasks/host-ammo-constructor-cache-loop-suffix.json",
            "constant_path": ".tmp/toolchain-batch156-ammo-constructor-cache-loop/results/cmsf2/tasks/host-ammo-constructor-cache-constant.json",
            "constant_address": "00bad7b8", "start": 0x00C029DC, "end": 0x00C1239C,
            "merge": "00735ae5", "loop": "00735ad0",
            "prefix": [
                ("00735abf", "MOVSD XMM1,qword ptr [0x00bad7b8]", "f20f100db8d7ba00"),
                ("00735ac7", "MOV EAX,0xc029dc", "b8dc29c000"),
                ("00735acc", "NOP dword ptr [EAX]", "0f1f4000"),
                ("00735ad0", "CMP dword ptr [EAX],0xb", "83380b"),
                ("00735ad3", "MOVSS XMM0,dword ptr [EAX + -0x14]", "f30f1040ec"),
                ("00735ad8", "JNZ 0x00735ae5", "750b"),
            ],
            "suffix": [
                ("00735ada", "CVTPS2PD XMM0,XMM0", "0f5ac0"),
                ("00735add", "ADDSD XMM0,XMM1", "f20f58c1"),
                ("00735ae1", "CVTPD2PS XMM0,XMM0", "660f5ac0"),
                ("00735ae5", "MULSS XMM0,XMM0", "f30f59c0"),
                ("00735ae9", "DIVSS XMM0,dword ptr [EAX + -0x8]", "f30f5e40f8"),
                ("00735aee", "MOVSS dword ptr [EAX + 0x38],XMM0", "f30f114038"),
                ("00735af3", "ADD EAX,0x6c", "83c06c"),
                ("00735af6", "CMP EAX,0xc1239c", "3d9c23c100"),
                ("00735afb", "JL 0x00735ad0", "7cd3"),
            ],
        },
    }
    def read_window(side: str, expected: dict, key: str) -> tuple[list[dict], str]:
        path = root / expected[f"{key}_path"]
        doc = read_json(path)
        window = doc.get("listing_window", {})
        expected_rows = expected[key]
        if (doc.get("schema") != "native-evidence-task-result-v1"
                or doc.get("program") != expected["program"]
                or doc.get("kind") != "listing_window" or doc.get("status") != "captured"
                or doc.get("completeness") != "complete"
                or window.get("start_address", "").lower() != expected_rows[0][0]
                or window.get("instruction_count") != len(expected_rows)
                or len(window.get("instructions", [])) != len(expected_rows)):
            raise ValueError(f"{side}: Ammo +0x68 {key} Listing window is incomplete or mismatched")
        actual = window["instructions"]
        for index, (address, text, byte_hex) in enumerate(expected_rows):
            item = actual[index]
            pcode = item.get("instruction_pcode_operand_snapshot")
            if (item.get("address", "").lower() != address
                    or item.get("text") != text
                    or item.get("instruction_bytes_status") != "complete"
                    or item.get("instruction_bytes_hex", "").lower() != byte_hex
                    or not isinstance(pcode, list)):
                raise ValueError(f"{side}: Ammo +0x68 {key} instruction mismatch at {address}")
        try:
            ref = path.relative_to(root).as_posix()
        except ValueError:
            ref = path.as_posix()
        return actual, ref + "#/listing_window/instructions"

    captures_out = {}
    for side, expected in captures.items():
        prefix, prefix_ref = read_window(side, expected, "prefix")
        suffix, suffix_ref = read_window(side, expected, "suffix")
        instructions = prefix + suffix
        by_address = {item["address"].lower(): item for item in instructions}
        expected_addresses = {item[0] for item in expected["prefix"] + expected["suffix"]}
        if set(by_address) != expected_addresses:
            raise ValueError(f"{side}: Ammo +0x68 Listing windows do not form the expected 15-instruction loop")
        typed = {address: item["instruction_pcode_operand_snapshot"]
                 for address, item in by_address.items()}

        def has_opcode(address: str, opcode: str) -> bool:
            return any(op.get("opcode") == opcode for op in typed[address])

        def has_input(address: str, space: str, offset: int) -> bool:
            for op in typed[address]:
                for item in op.get("input_storage_snapshots", []):
                    storage = item.get("storage_snapshot", {})
                    if space == "const":
                        if storage.get("is_constant") is not True:
                            continue
                        value = storage.get("constant_offset_unsigned")
                        if value is not None and int(value) == offset:
                            return True
                    else:
                        if storage.get("address_space") != space:
                            continue
                        value = storage.get("address_offset_hex")
                        if value is not None and int(value, 16) == offset:
                            return True
            return False

        def site(part: str, index: int) -> str:
            return expected[part][index][0]

        if (len(by_address) != 15
                or expected["prefix"][-1][1].split()[-1].lower() != "0x" + expected["merge"]
                or expected["suffix"][-1][1].split()[-1].lower() != "0x" + expected["loop"]
                or not has_opcode(site("prefix", 5), "CBRANCH")
                or not has_input(site("prefix", 5), "ram", int(expected["merge"], 16))
                or not has_input(site("prefix", 0), "ram", int(expected["constant_address"], 16))
                or not has_input(site("prefix", 1), "const", expected["start"])
                or not has_opcode(site("prefix", 3), "LOAD")
                or not has_input(site("prefix", 3), "const", 11)
                or not has_input(site("prefix", 4), "const", 0xFFFFFFEC)
                or not has_opcode(site("prefix", 4), "LOAD")
                or not has_opcode(site("suffix", 0), "FLOAT2FLOAT")
                or not has_opcode(site("suffix", 1), "FLOAT_ADD")
                or not has_opcode(site("suffix", 2), "FLOAT2FLOAT")
                or not has_opcode(site("suffix", 3), "FLOAT_MULT")
                or not has_opcode(site("suffix", 4), "FLOAT_DIV")
                or not has_input(site("suffix", 4), "const", 0xFFFFFFF8)
                or not has_opcode(site("suffix", 5), "STORE")
                or not has_input(site("suffix", 5), "const", 0x38)
                or not has_opcode(site("suffix", 6), "INT_ADD")
                or not has_input(site("suffix", 6), "const", 0x6C)
                or not has_opcode(site("suffix", 7), "INT_LESS")
                or not has_input(site("suffix", 7), "const", expected["end"])
                or not has_opcode(site("suffix", 8), "CBRANCH")
                or not has_input(site("suffix", 8), "ram", int(expected["loop"], 16))):
            raise ValueError(f"{side}: Ammo +0x68 typed Listing flow is not the captured loop")

        if (expected["start"] != expected["base"] + 0x30 + 0x6c
                or expected["end"] != expected["base"] + expected["rows"] * 0x6c + 0x30):
            raise ValueError(f"{side}: Ammo +0x68 initializer address range is inconsistent")
        constant_path = root / expected["constant_path"]
        constant = read_json(constant_path)
        if (constant.get("schema") != "native-evidence-task-result-v1"
                or constant.get("program") != expected["program"]
                or constant.get("kind") != "exact_read" or constant.get("status") != "captured"
                or constant.get("address", "").lower() != expected["constant_address"]
                or constant.get("read_length_bytes") != 8 or constant.get("bytes_read") != 8
                or constant.get("read_status") != "complete"
                or constant.get("completeness") != "complete"
                or constant.get("raw_hex", "").lower() != "0000000000005940"):
            raise ValueError(f"{side}: Ammo +0x68 exact double-100 evidence is incomplete or mismatched")
        try:
            constant_ref = constant_path.relative_to(root).as_posix()
        except ValueError:
            constant_ref = constant_path.as_posix()
        captures_out[side] = {
            "program": expected["program"], "constructor_entry": expected["entry"],
            "prefix_listing_ref": prefix_ref, "suffix_listing_ref": suffix_ref,
            "prefix_instruction_count": len(prefix), "suffix_instruction_count": len(suffix),
            "local_loop_instruction_count": 15, "start_pointer": f"0x{expected['start']:08X}",
            "exclusive_end_pointer": f"0x{expected['end']:08X}",
            "table_base": f"0x{expected['base']:08X}", "row_stride_bytes": 0x6c,
            "processed_index_domain": {"minimum_inclusive": 1,
                                        "maximum_inclusive": expected["rows"] - 1,
                                        "row_zero_skipped": True},
            "sites": {"kind_guard": expected["prefix"][3][0],
                      "input_load_plus1c": expected["prefix"][4][0],
                      "conditional_add_branch": expected["prefix"][5][0],
                      "branch_join": expected["merge"],
                      "denominator_load_plus28": expected["suffix"][4][0],
                      "cache_store_plus68": expected["suffix"][5][0],
                      "stride_increment": expected["suffix"][6][0],
                      "end_compare": expected["suffix"][7][0],
                      "backedge": expected["suffix"][8][0]},
            "constant_100_double": {"capture_ref": constant_ref,
                                    "address": expected["constant_address"],
                                    "width_bytes": 8, "raw_hex": constant["raw_hex"].lower(),
                                    "value_f64": struct.unpack("<d", bytes.fromhex(constant["raw_hex"]))[0]},
        }
    if (captures_out["source"]["constant_100_double"]["raw_hex"]
            != captures_out["target"]["constant_100_double"]["raw_hex"]):
        raise ValueError("source and target Ammo +0x68 loop constants differ")
    return {
        "scope": "paired captured local inlined Ammo startup +0x68 loop only",
        "source_target_loop_evidence": captures_out,
        "target_index_is_unassigned": True,
        "rounding_precondition": "same round-to-nearest behavior as the existing Python normalizer",
        "runtime_mxcsr_rounding_control": "unknown",
        "runtime_ftz_daz_state": "unknown",
        "new_target_index_above_592_is_not_in_the_captured_host_loop": True,
        "explicit_replay_required_for_new_target_cache_field": True,
        "other_startup_effects_proved": False,
        "complete_constructor_or_startup_reconstructed": False,
    }


def _ammo_plus18_local_formula_evidence(root: Path) -> dict:
    """Validate the captured +0x18 threshold/formula segment, not its callers."""
    captures = {
        "source": {
            "program": "cmbs_unpacked.exe", "entry": "00707610",
            "path": ".tmp/toolchain-batch161-ammo-wide-scalar-consumers/results/cmbs/functions/00707610_full-v1.json",
            "cfg_path": ".tmp/toolchain-batch161-ammo-wide-scalar-consumers/results/cmbs/tasks/source-ammo-wide-scalar-cfg.json",
            "cfg_task": "source-ammo-wide-scalar-cfg", "blocks": 306, "instructions": 1525,
            "row_base": 0x00C047F0, "plus18_load": "00708671", "threshold": "00bb0180",
            "jc": "00708682", "fallback": "007086b8", "desc_base": 0x00AF1890,
            "helper_caller_sites": {
                "row_pointer_restore": ("007077c1", "MOV EDI,dword ptr [EBP + -0x58]"),
                "descriptor_argument": ("007077c5", "PUSH dword ptr [EDI + 0x14]"),
                "plus18_helper_input": ("007077c8", "MOVSS XMM2,dword ptr [EDI + 0x18]"),
                "helper_call": ("007077cd", "CALL 0x0078a860"),
                "helper_result_branch": ("007077d2", "TEST AL,AL"),
            },
            "anchors": {
                "row_index_stride": ("00707665", "IMUL ESI,ESI,0x6c", "INT_MULT", (0x6c,)),
                "ammo_row_base": ("0070766b", "ADD ESI,0xc047f0", "INT_ADD", (0x00C047F0,)),
                "ammo_plus18_load": ("00708671", "MOVSS XMM0,dword ptr [ESI + 0x18]", "LOAD", (0x18,)),
                "threshold_compare": ("00708676", "COMISS XMM0,dword ptr [0x00bb0180]", "FLOAT_LESS", (0x00BB0180,)),
                "threshold_branch": ("00708682", "JC 0x007086b8", "CBRANCH", (0x007086B8,)),
                "descriptor_index_stride": ("00708684", "IMUL EAX,dword ptr [ESI + 0x14],0x4c", "INT_MULT", (0x14, 0x4c)),
                "descriptor_plus4_guard": ("00708688", "CMP dword ptr [EAX + 0xaf1894],0x1", "LOAD", (0x00AF1894, 1)),
                "descriptor_branch": ("0070868f", "JZ 0x007086b8", "CBRANCH", (0x007086B8,)),
                "formula_constant": ("00708691", "MOVSS XMM0,dword ptr [0x00baee1c]", "COPY", (0x00BAEE1C,)),
                "formula_subtract": ("00708699", "SUBSS XMM0,XMM1", "FLOAT_SUB", ()),
                "formula_coefficient": ("0070869d", "MULSS XMM0,dword ptr [0x00baeb6c]", "FLOAT_MULT", (0x00BAEB6C,)),
                "formula_add": ("007086a5", "ADDSS XMM0,XMM1", "FLOAT_ADD", ()),
                "formula_divide": ("007086a9", "DIVSS XMM0,XMM1", "FLOAT_DIV", ()),
                "formula_scale": ("007086ad", "MULSS XMM0,XMM4", "FLOAT_MULT", ()),
                "formula_result_store": ("007086b1", "MOVSS dword ptr [EBP + -0x30],XMM0", "STORE", ()),
                "fallback_constant": ("007086b8", "MOVSS XMM0,dword ptr [0x00baebd4]", "COPY", (0x00BAEBD4,)),
            },
        },
        "target": {
            "program": "CM Shock Force 2.exe", "entry": "006fee90",
            "path": ".tmp/toolchain-batch161-ammo-wide-scalar-consumers/results/cmsf2/functions/006fee90_full-v1.json",
            "cfg_path": ".tmp/toolchain-batch161-ammo-wide-scalar-consumers/results/cmsf2/tasks/host-ammo-wide-scalar-cfg.json",
            "cfg_task": "host-ammo-wide-scalar-cfg", "blocks": 306, "instructions": 1526,
            "row_base": 0x00C02940, "plus18_load": "006ffef1", "threshold": "00badbb8",
            "jc": "006fff02", "fallback": "006fff38", "desc_base": 0x00ADAE00,
            "helper_caller_sites": {
                "row_pointer_restore": ("006ff041", "MOV EDI,dword ptr [EBP + -0x58]"),
                "descriptor_argument": ("006ff045", "PUSH dword ptr [EDI + 0x14]"),
                "plus18_helper_input": ("006ff048", "MOVSS XMM2,dword ptr [EDI + 0x18]"),
                "helper_call": ("006ff04d", "CALL 0x00782e90"),
                "helper_result_branch": ("006ff052", "TEST AL,AL"),
            },
            "anchors": {
                "row_index_stride": ("006feee5", "IMUL ESI,ESI,0x6c", "INT_MULT", (0x6c,)),
                "ammo_row_base": ("006feeeb", "ADD ESI,0xc02940", "INT_ADD", (0x00C02940,)),
                "ammo_plus18_load": ("006ffef1", "MOVSS XMM0,dword ptr [ESI + 0x18]", "LOAD", (0x18,)),
                "threshold_compare": ("006ffef6", "COMISS XMM0,dword ptr [0x00badbb8]", "FLOAT_LESS", (0x00BADBB8,)),
                "threshold_branch": ("006fff02", "JC 0x006fff38", "CBRANCH", (0x006FFF38,)),
                "descriptor_index_stride": ("006fff04", "IMUL EAX,dword ptr [ESI + 0x14],0x4c", "INT_MULT", (0x14, 0x4c)),
                "descriptor_plus4_guard": ("006fff08", "CMP dword ptr [EAX + 0xadae04],0x1", "LOAD", (0x00ADAE04, 1)),
                "descriptor_branch": ("006fff0f", "JZ 0x006fff38", "CBRANCH", (0x006FFF38,)),
                "formula_constant": ("006fff11", "MOVSS XMM0,dword ptr [0x00bac83c]", "COPY", (0x00BAC83C,)),
                "formula_subtract": ("006fff19", "SUBSS XMM0,XMM1", "FLOAT_SUB", ()),
                "formula_coefficient": ("006fff1d", "MULSS XMM0,dword ptr [0x00bac594]", "FLOAT_MULT", (0x00BAC594,)),
                "formula_add": ("006fff25", "ADDSS XMM0,XMM1", "FLOAT_ADD", ()),
                "formula_divide": ("006fff29", "DIVSS XMM0,XMM1", "FLOAT_DIV", ()),
                "formula_scale": ("006fff2d", "MULSS XMM0,XMM3", "FLOAT_MULT", ()),
                "formula_result_store": ("006fff31", "MOVSS dword ptr [EBP + -0x30],XMM0", "STORE", ()),
                "fallback_constant": ("006fff38", "MOVSS XMM0,dword ptr [0x00bac5f4]", "COPY", (0x00BAC5F4,)),
            },
        },
    }
    capture_out = {}
    for side, expected in captures.items():
        function_path = root / expected["path"]
        function_doc = read_json(function_path)
        function = function_doc.get("function", {})
        if (function_doc.get("schema") != "native-evidence-function-v1"
                or function_doc.get("program") != expected["program"]
                or function_doc.get("view") != "full-v1"
                or function.get("status") != "captured"
                or function.get("entry", "").lower() != expected["entry"]
                or function.get("listing_truncated") is not False
                or type(function.get("listing_instruction_count")) is not int
                or function.get("listing_instruction_count") != len(function.get("listing", []))):
            raise ValueError(f"{side}: Ammo +0x18 full Listing is incomplete or mismatched")
        full_listing = {item.get("address", "").lower(): item.get("text", "")
                        for item in function["listing"]}

        cfg_path = root / expected["cfg_path"]
        cfg_doc = read_json(cfg_path)
        cfg = cfg_doc.get("listing_cfg", {})
        if (cfg_doc.get("schema") != "native-evidence-task-result-v1"
                or cfg_doc.get("task_id") != expected["cfg_task"]
                or cfg_doc.get("program") != expected["program"]
                or cfg_doc.get("kind") != "listing_cfg" or cfg_doc.get("status") != "captured"
                or cfg.get("entry_address", "").lower() != expected["entry"]
                or cfg.get("global_stop_reason") != "worklist_exhausted"
                or cfg.get("traversal_truncated") is not False
                or cfg.get("pending_work")
                or cfg.get("blocks_captured") != expected["blocks"]
                or cfg.get("instructions_captured") != expected["instructions"]
                or len(cfg.get("blocks", [])) != expected["blocks"]):
            raise ValueError(f"{side}: Ammo +0x18 CFG capture is incomplete or mismatched")
        by_address = {}
        for block in cfg["blocks"]:
            for item in block.get("instructions", []):
                address = item.get("address", "").lower()
                if address in by_address:
                    raise ValueError(f"{side}: duplicate CFG instruction address {address}")
                by_address[address] = item
        if len(by_address) != expected["instructions"]:
            raise ValueError(f"{side}: Ammo +0x18 CFG instruction count disagrees with captured rows")
        for address, text in expected["helper_caller_sites"].values():
            if full_listing.get(address) != text or by_address.get(address, {}).get("text") != text:
                raise ValueError(f"{side}: Ammo +0x18 helper caller anchor mismatch at {address}")

        sites = {}
        for label, (address, text, opcode, required_values) in expected["anchors"].items():
            listing_text = full_listing.get(address)
            item = by_address.get(address)
            if listing_text != text or not isinstance(item, dict) or item.get("text") != text:
                raise ValueError(f"{side}: Ammo +0x18 Listing anchor mismatch at {address}")
            if (item.get("instruction_bytes_status") != "complete"
                    or not item.get("instruction_bytes_hex")
                    or item.get("instruction_bytes_read") != len(bytes.fromhex(item.get("instruction_bytes_hex", "")))
                    or not isinstance(item.get("instruction_pcode_operand_snapshot"), list)):
                raise ValueError(f"{side}: Ammo +0x18 instruction evidence incomplete at {address}")
            ops = item["instruction_pcode_operand_snapshot"]
            if not any(op.get("opcode") == opcode for op in ops):
                raise ValueError(f"{side}: Ammo +0x18 typed P-code opcode mismatch at {address}")

            def has_value(value: int) -> bool:
                for op in ops:
                    for operand in op.get("input_storage_snapshots", []):
                        storage = operand.get("storage_snapshot") or {}
                        if storage.get("is_constant") is True:
                            raw_value = storage.get("constant_offset_unsigned")
                            if raw_value is not None and int(raw_value) == value:
                                return True
                        if storage.get("address_space") == "ram":
                            raw_value = storage.get("address_offset_hex")
                            if raw_value is not None and int(raw_value, 16) == value:
                                return True
                return False

            if any(not has_value(value) for value in required_values):
                raise ValueError(f"{side}: Ammo +0x18 typed P-code operands mismatch at {address}")
            sites[label] = {"address": address, "instruction": text,
                            "instruction_bytes_hex": item["instruction_bytes_hex"],
                            "pcode_opcodes": [op.get("opcode") for op in ops]}

        if (expected["anchors"]["ammo_plus18_load"][0] != expected["plus18_load"]
                or int(expected["anchors"]["row_index_stride"][0], 16) >= int(expected["plus18_load"], 16)
                or int(expected["anchors"]["ammo_row_base"][0], 16) >= int(expected["plus18_load"], 16)):
            raise ValueError(f"{side}: captured Ammo +0x18 row/effect address chain is inconsistent")
        stride = int("0x" + expected["anchors"]["row_index_stride"][0], 16)
        base_site = int("0x" + expected["anchors"]["ammo_row_base"][0], 16)
        plus18_site = int(expected["plus18_load"], 16)
        threshold_site = int("0x" + expected["anchors"]["threshold_compare"][0], 16)
        if not (stride < base_site < plus18_site and base_site < threshold_site):
            raise ValueError(f"{side}: Ammo +0x18 row pointer precedes captured field consumer unexpectedly")
        try:
            function_ref = function_path.relative_to(root).as_posix()
            cfg_ref = cfg_path.relative_to(root).as_posix()
        except ValueError:
            function_ref, cfg_ref = function_path.as_posix(), cfg_path.as_posix()
        capture_out[side] = {
            "program": expected["program"], "function_entry": expected["entry"],
            "function_listing_ref": function_ref + "#/function/listing",
            "cfg_ref": cfg_ref + "#/listing_cfg/blocks",
            "cfg_global_stop_reason": cfg["global_stop_reason"],
            "cfg_owner_instruction_count": cfg["instructions_captured"],
            "cfg_block_count": cfg["blocks_captured"],
            "unresolved_indirect_flow_count": len(cfg["unresolved_indirect_flows"]),
            "ammo_row_base": f"0x{expected['row_base']:08X}",
            "ammo_row_stride_bytes": 0x6c,
            "source_row_pointer_sites": {
                "index_times_stride": sites["row_index_stride"],
                "base_add": sites["ammo_row_base"],
            },
            "secondary_helper_caller_sites": {
                label: {"address": address, "instruction": instruction}
                for label, (address, instruction) in expected["helper_caller_sites"].items()
            },
            "descriptor_physical_base": f"0x{expected['desc_base']:08X}",
            "descriptor_stride_bytes": 0x4c,
            "sites": sites,
            "captured_local_branch_scope": {
                "threshold_branch_target": expected["fallback"],
                "descriptor_plus4_branch_target": expected["fallback"],
                "formula_requires_threshold_branch_fallthrough": True,
                "formula_requires_descriptor_plus4_not_1": True,
                "earlier_descriptor_plus8_equals_11_return_guard_is_outside_this_local_segment": True,
            },
        }

    constants = {
        "threshold": ("source-ammo-plus18-threshold", "host-ammo-plus18-threshold", "00bb0180", "00badbb8", "00002041"),
        "formula_constant": ("source-ammo-plus18-formula-constant", "host-ammo-plus18-formula-constant", "00baee1c", "00bac83c", "0000803f"),
        "formula_coefficient": ("source-ammo-plus18-formula-coefficient", "host-ammo-plus18-formula-coefficient", "00baeb6c", "00bac594", "0000003f"),
        "fallback_scale": ("source-ammo-plus18-fallback-scale", "host-ammo-plus18-fallback-scale", "00baebd4", "00bac5f4", "9a99193f"),
    }
    constants_out = {}
    for label, (source_task, host_task, source_address, host_address, expected_raw) in constants.items():
        constants_out[label] = {}
        for side, task_id, program, address in (
                ("source", source_task, "cmbs_unpacked.exe", source_address),
                ("target", host_task, "CM Shock Force 2.exe", host_address)):
            path = root / ".tmp/toolchain-batch162-ammo-plus18-branch-inputs/results" / (
                "cmbs" if side == "source" else "cmsf2") / "tasks" / f"{task_id}.json"
            doc = read_json(path)
            if (doc.get("schema") != "native-evidence-task-result-v1"
                    or doc.get("task_id") != task_id or doc.get("program") != program
                    or doc.get("kind") != "exact_read" or doc.get("status") != "captured"
                    or doc.get("address", "").lower() != address
                    or doc.get("read_length_bytes") != 4 or doc.get("bytes_read") != 4
                    or doc.get("read_status") != "complete" or doc.get("completeness") != "complete"
                    or doc.get("raw_hex", "").lower() != expected_raw
                    or doc.get("memory_block_at_read_start", {}).get("read_range_within_block") is not True):
                raise ValueError(f"{side}: Ammo +0x18 exact constant {label} is incomplete or mismatched")
            try:
                capture_ref = path.relative_to(root).as_posix()
            except ValueError:
                capture_ref = path.as_posix()
            constants_out[label][side] = {
                "capture_ref": capture_ref, "task_id": task_id, "address": address,
                "width_bytes": 4, "raw_hex": doc["raw_hex"].lower(),
                "float32_value": struct.unpack("<f", bytes.fromhex(doc["raw_hex"]))[0],
            }
        if constants_out[label]["source"]["raw_hex"] != constants_out[label]["target"]["raw_hex"]:
            raise ValueError(f"paired Ammo +0x18 {label} constants differ")

    helper_summary = {}
    for side, expected in (("source", ("cmbs", "source-ammo-plus18-branch-helper", "cmbs_unpacked.exe", "0078a860", "0078a010")),
                           ("target", ("cmsf2", "host-ammo-plus18-branch-helper", "CM Shock Force 2.exe", "00782e90", "00782640"))):
        folder, task_id, program, entry, callee = expected
        path = root / ".tmp/toolchain-batch162-ammo-plus18-branch-inputs/results" / folder / "tasks" / f"{task_id}.json"
        task = read_json(path)
        if (task.get("schema") != "native-evidence-task-result-v1"
                or task.get("task_id") != task_id or task.get("program") != program
                or task.get("kind") != "function" or task.get("status") != "captured"
                or task.get("entry", "").lower() != entry
                or task.get("completeness") != "complete"
                or task.get("details_ref") != f"functions/{entry}_full-v1.json"):
            raise ValueError(f"{side}: Ammo +0x18 helper task metadata mismatched")
        path = path.parent.parent / task["details_ref"]
        doc = read_json(path)
        listing = doc.get("function", {}).get("listing", [])
        function = doc.get("function", {})
        if (doc.get("schema") != "native-evidence-function-v1" or doc.get("program") != program
                or doc.get("view") != "full-v1" or function.get("status") != "captured"
                or function.get("entry", "").lower() != entry or function.get("listing_truncated") is not False
                or function.get("listing_instruction_count") != 55 or len(listing) != 55):
            raise ValueError(f"{side}: Ammo +0x18 helper full Listing is incomplete or mismatched")
        calls = [item for item in listing if item.get("text", "").lower() == f"call 0x{callee}"]
        if len(calls) != 2:
            raise ValueError(f"{side}: Ammo +0x18 helper does not contain the two captured unresolved callees")
        try:
            ref = path.relative_to(root).as_posix()
        except ValueError:
            ref = path.as_posix()
        helper_summary[side] = {"capture_ref": ref + "#/function/listing", "entry": entry,
                                "instruction_count": 55, "forwarded_xmm2_to_xmm3": True,
                                "unclosed_callee": callee, "call_count": len(calls),
                                "implementation_semantics_closed": False}

    return {
        "scope": "captured local Ammo +0x18 float32 threshold/formula-input projection only",
        "paired_local_threshold_formula_evidence": capture_out,
        "paired_exact_float32_constants": constants_out,
        "constants_raw_equal": True,
        "branch_conditions": {
            "formula_path": "COMISS + JC falls through (ordered source +0x18 >= 10.0), then descriptor physical +0x04 must not equal 1; an earlier descriptor physical +0x08 == 11 guard must also not return",
            "unordered_or_below_threshold_path": "COMISS/JC routes unordered (including NaN) and values below 10.0 to the captured fallback constant",
            "target_guards_satisfied": None,
            "target_descriptor_plus8_guard_satisfied": None,
            "target_descriptor_plus4_guard_satisfied": None,
            "same_incoming_xmm1_context_required": True,
            "same_xmm_scale_input_required": True,
        },
        "helper_followup_evidence": helper_summary,
        "other_consumers_and_helper_callees_closed": False,
        "complete_function_or_formula_equivalence": False,
        "target_identity_assigned": False,
        "unproved": [
            "target descriptor +0x08 early-return and +0x04 == 1 local branch conditions",
            "equality of incoming XMM1 and scale register context at any future target execution",
            "the two downstream helper callees and any other consumers of Ammo +0x18",
            "complete Ammo-row identity, all other function branches, runtime execution, and whole-record equivalence",
        ],
    }


def _ammo_zero_linked_factory_input_evidence(root: Path) -> dict:
    """Validate the narrow caller -> Ammo factory -> ballistic input chain."""
    sides = {
        "source": {
            "program": "cmbs_unpacked.exe", "folder": "cmbs",
            "initializer": {"entry": "005c0dd0", "task": "source-ammo-linked-input-initializer-cfg",
                            "file": "source-ammo-linked-input-initializer-cfg.json", "blocks": 28, "instructions": 121,
                            "row_base": 0x00C047F0,
                            "anchors": {
                                "row_index_stride": ("005c0ecf", "IMUL EAX,ECX,0x6c", ("INT_MULT",), (0x6c,), ()),
                                "initializer_plus4c": ("005c0ed2", "PUSH dword ptr [EAX + 0xc0483c]", ("LOAD",), (0xC0483C,), ()),
                                "initializer_plus48": ("005c0ed8", "MOV EDX,dword ptr [EAX + 0xc04838]", ("LOAD",), (0xC04838,), ()),
                                "initializer_plus44": ("005c0ede", "MOVSS XMM3,dword ptr [EAX + 0xc04834]", ("LOAD",), (0xC04834,), ()),
                                "initializer_factory_call": ("005c0ee6", "CALL 0x005b7d50", ("CALL",), (0x005B7D50,), ()),
                            }},
            "factory": {"entry": "005b7d50", "task": "source-ammo-linked-input-factory-cfg",
                         "file": "source-ammo-linked-input-factory-cfg.json", "blocks": 17, "instructions": 163,
                         "anchors": {
                                "factory_plus40_float_input": ("005b7f1b", "MOVSS XMM5,dword ptr [EDI + 0xc04830]", ("LOAD",), (0xC04830,), ("EDI",)),
                                "factory_plus30_dispatch_input": ("005b7efd", "MOV ECX,dword ptr [EDI + 0xc04820]", ("LOAD",), (0xC04820,), ("EDI",)),
                             "save_edx_plus48": ("005b7d8b", "MOV dword ptr [EBP + -0x24],EDX", ("STORE",), (0xFFFFFFDC,), ()),
                             "save_xmm3_plus44": ("005b7d8e", "MOVSS dword ptr [EBP + -0x20],XMM3", ("STORE",), (0xFFFFFFE0,), ()),
                             "reload_edx_plus48": ("005b7f64", "MOV EDX,dword ptr [EBP + -0x24]", ("LOAD",), (0xFFFFFFDC,), ()),
                             "factory_plus4c_stack_input": ("005b7f85", "PUSH dword ptr [EBX + 0x8]", ("LOAD",), (0x8,), ()),
                             "factory_plus44_float_input": ("005b7f88", "MOVSS XMM0,dword ptr [EBP + -0x20]", ("LOAD",), (0xFFFFFFE0,), ()),
                             "factory_ballistic_call": ("005b7f9e", "CALL 0x0066fbc0", ("CALL",), (0x0066FBC0,), ()),
                         }},
            "ballistic": {"entry": "0066fbc0", "task": "source-ammo-ballistic-linked-inputs-cfg",
                           "file": "source-ammo-ballistic-linked-inputs-cfg.json", "blocks": 116, "instructions": 473,
                           "anchors": {
                               "plus40_float_load": ("00670317", "MOVSS XMM0,dword ptr [EBP + 0x8]", ("LOAD",), (0x8,), ("EBP",)),
                               "plus30_dispatch_copy": ("0066fbd9", "MOV ESI,ECX", ("COPY",), (), ("ECX",)),
                               "plus30_kind_compare": ("0066fbec", "CMP ESI,0xb", ("INT_LESS", "INT_SLESS"), (0xb,), ("ESI",)),
                               "plus30_kind_branch": ("0066fbef", "JNZ 0x0066fc04", ("CBRANCH",), (0x0066FC04,), ()),
                               "save_entry_edx": ("0066fbcc", "MOV dword ptr [ESP + 0x34],EDX", ("STORE",), (0x34,), ("EDX",)),
                               "plus44_float_load": ("0066fc33", "MOVSS XMM1,dword ptr [EBP + 0xc]", ("LOAD",), (0xc,), ()),
                               "plus48_counter_load": ("00670340", "MOV ECX,dword ptr [ESP + 0x3c]", ("LOAD",), (0x3c,), ()),
                               "plus48_counter_test": ("00670373", "TEST ECX,ECX", ("INT_EQUAL",), (0,), ("ECX",)),
                               "plus48_zero_branch": ("00670375", "JZ 0x006703c6", ("CBRANCH",), (0x006703C6,), ()),
                               "plus4c_count_threshold": ("0067037b", "CMP EAX,dword ptr [EBP + 0x10]", ("LOAD",), (0x10,), ()),
                           }},
            "initializer_frame": {"file": "source-initializer-frame.json", "window": "005c0ecf", "call_site": "005c0ee6", "call": "CALL 0x005b7d50"},
            "factory_frame": {"file": "source-factory-frame.json", "window": "005b7f5c", "call_site": "005b7f9e", "call": "CALL 0x0066fbc0"},
        },
        "target": {
            "program": "CM Shock Force 2.exe", "folder": "cmsf2",
            "initializer": {"entry": "005bab00", "task": "host-ammo-linked-input-initializer-cfg",
                            "file": "host-ammo-linked-input-initializer-cfg.json", "blocks": 28, "instructions": 121,
                            "row_base": 0x00C02940,
                            "anchors": {
                                "row_index_stride": ("005babff", "IMUL EAX,ECX,0x6c", ("INT_MULT",), (0x6c,), ()),
                                "initializer_plus4c": ("005bac02", "PUSH dword ptr [EAX + 0xc0298c]", ("LOAD",), (0xC0298C,), ()),
                                "initializer_plus48": ("005bac08", "MOV EDX,dword ptr [EAX + 0xc02988]", ("LOAD",), (0xC02988,), ()),
                                "initializer_plus44": ("005bac0e", "MOVSS XMM3,dword ptr [EAX + 0xc02984]", ("LOAD",), (0xC02984,), ()),
                                "initializer_factory_call": ("005bac16", "CALL 0x005b2070", ("CALL",), (0x005B2070,), ()),
                            }},
            "factory": {"entry": "005b2070", "task": "host-ammo-linked-input-factory-cfg",
                         "file": "host-ammo-linked-input-factory-cfg.json", "blocks": 17, "instructions": 163,
                         "anchors": {
                             "factory_plus40_float_input": ("005b223b", "MOVSS XMM5,dword ptr [EDI + 0xc02980]", ("LOAD",), (0xC02980,), ("EDI",)),
                             "factory_plus30_dispatch_input": ("005b221d", "MOV ECX,dword ptr [EDI + 0xc02970]", ("LOAD",), (0xC02970,), ("EDI",)),
                             "save_edx_plus48": ("005b20ab", "MOV dword ptr [EBP + -0x24],EDX", ("STORE",), (0xFFFFFFDC,), ()),
                             "save_xmm3_plus44": ("005b20ae", "MOVSS dword ptr [EBP + -0x20],XMM3", ("STORE",), (0xFFFFFFE0,), ()),
                             "reload_edx_plus48": ("005b2284", "MOV EDX,dword ptr [EBP + -0x24]", ("LOAD",), (0xFFFFFFDC,), ()),
                             "factory_plus4c_stack_input": ("005b22a5", "PUSH dword ptr [EBX + 0x8]", ("LOAD",), (0x8,), ()),
                             "factory_plus44_float_input": ("005b22a8", "MOVSS XMM0,dword ptr [EBP + -0x20]", ("LOAD",), (0xFFFFFFE0,), ()),
                             "factory_ballistic_call": ("005b22be", "CALL 0x00668040", ("CALL",), (0x00668040,), ()),
                         }},
            "ballistic": {"entry": "00668040", "task": "host-ammo-ballistic-linked-inputs-cfg",
                           "file": "host-ammo-ballistic-linked-inputs-cfg.json", "blocks": 116, "instructions": 473,
                           "anchors": {
                               "plus40_float_load": ("00668797", "MOVSS XMM0,dword ptr [EBP + 0x8]", ("LOAD",), (0x8,), ("EBP",)),
                               "plus30_dispatch_copy": ("00668059", "MOV ESI,ECX", ("COPY",), (), ("ECX",)),
                               "plus30_kind_compare": ("0066806c", "CMP ESI,0xb", ("INT_LESS", "INT_SLESS"), (0xb,), ("ESI",)),
                               "plus30_kind_branch": ("0066806f", "JNZ 0x00668084", ("CBRANCH",), (0x00668084,), ()),
                               "save_entry_edx": ("0066804c", "MOV dword ptr [ESP + 0x34],EDX", ("STORE",), (0x34,), ("EDX",)),
                               "plus44_float_load": ("006680b3", "MOVSS XMM1,dword ptr [EBP + 0xc]", ("LOAD",), (0xc,), ()),
                               "plus48_counter_load": ("006687c0", "MOV ECX,dword ptr [ESP + 0x3c]", ("LOAD",), (0x3c,), ()),
                               "plus48_counter_test": ("006687f3", "TEST ECX,ECX", ("INT_EQUAL",), (0,), ("ECX",)),
                               "plus48_zero_branch": ("006687f5", "JZ 0x00668846", ("CBRANCH",), (0x00668846,), ()),
                               "plus4c_count_threshold": ("006687fb", "CMP EAX,dword ptr [EBP + 0x10]", ("LOAD",), (0x10,), ()),
                           }},
            "initializer_frame": {"file": "host-initializer-frame.json", "window": "005babff", "call_site": "005bac16", "call": "CALL 0x005b2070"},
            "factory_frame": {"file": "host-factory-frame.json", "window": "005b227c", "call_site": "005b22be", "call": "CALL 0x00668040"},
        },
    }

    def read_cfg(side: str, role: str, expected: dict) -> dict:
        path = root / ".tmp/toolchain-batch166-ammo-linked-factory-inputs/results" / sides[side]["folder"] / "tasks" / expected["file"]
        if role == "ballistic":
            path = root / ".tmp/toolchain-batch167-ammo-ballistic-linked-inputs/results" / sides[side]["folder"] / "tasks" / expected["file"]
        doc = read_json(path)
        cfg = doc.get("listing_cfg", {})
        if (doc.get("schema") != "native-evidence-task-result-v1"
                or doc.get("task_id") != expected["task"] or doc.get("program") != sides[side]["program"]
                or doc.get("kind") != "listing_cfg" or doc.get("status") != "captured"
                or doc.get("completeness") != "complete"
                or cfg.get("entry_address", "").lower() != expected["entry"]
                or cfg.get("entry_function_status") != "defined_at_exact_entry"
                or cfg.get("global_stop_reason") != "worklist_exhausted"
                or cfg.get("traversal_truncated") is not False
                or cfg.get("blocks_captured") != expected["blocks"]
                or cfg.get("instructions_captured") != expected["instructions"]
                or len(cfg.get("blocks", [])) != expected["blocks"]
                or cfg.get("pending_work") != []):
            raise ValueError(f"{side}: {role} CFG capture is incomplete or mismatched")
        instructions = {}
        for block in cfg["blocks"]:
            for item in block.get("instructions", []):
                address = item.get("address", "").lower()
                if address in instructions:
                    raise ValueError(f"{side}: duplicate {role} CFG instruction {address}")
                instructions[address] = item
        if len(instructions) != expected["instructions"]:
            raise ValueError(f"{side}: {role} CFG instruction count disagrees with captured rows")
        sites = {}
        for label, (address, text, required_opcodes, values, registers) in expected["anchors"].items():
            item = instructions.get(address)
            if (not isinstance(item, dict) or item.get("text") != text
                    or item.get("instruction_bytes_status") != "complete"
                    or not item.get("instruction_bytes_hex")
                    or item.get("instruction_bytes_read") != len(bytes.fromhex(item.get("instruction_bytes_hex", "")))):
                raise ValueError(f"{side}: {role} Listing anchor mismatch/incomplete at {address}")
            pcode = item.get("instruction_pcode_operand_snapshot")
            if not isinstance(pcode, list) or any(not any(op.get("opcode") == expected_opcode for op in pcode)
                                                  for expected_opcode in required_opcodes):
                raise ValueError(f"{side}: {role} typed P-code opcode mismatch at {address}")
            seen_values, seen_registers = set(), set()
            for op in pcode:
                for operand in op.get("input_storage_snapshots", []):
                    storage = operand.get("storage_snapshot") or {}
                    if storage.get("is_constant") is True:
                        raw_value = storage.get("constant_offset_unsigned")
                        if raw_value is not None:
                            seen_values.add(int(raw_value))
                    if storage.get("address_space") == "ram":
                        raw_value = storage.get("address_offset_hex")
                        if raw_value is not None:
                            seen_values.add(int(raw_value, 16))
                    if storage.get("register_name"):
                        seen_registers.add(storage["register_name"])
            if any(value not in seen_values for value in values) or any(register not in seen_registers for register in registers):
                raise ValueError(f"{side}: {role} typed P-code operand mismatch at {address}")
            sites[label] = {"address": address, "instruction": text,
                            "instruction_bytes_hex": item["instruction_bytes_hex"],
                            "pcode_opcodes": [op.get("opcode") for op in pcode],
                            "register_outputs": [
                                output.get("register_name") for op in pcode
                                if isinstance((output := op.get("output_storage_snapshot")), dict)
                                and output.get("address_space") == "register"
                                and output.get("register_name")],
                            "register_output_storage": [
                                {"register_name": output.get("register_name"),
                                 "address_offset_hex": output.get("address_offset_hex"),
                                 "size_bytes": output.get("size_bytes")}
                                for op in pcode
                                if isinstance((output := op.get("output_storage_snapshot")), dict)
                                and output.get("address_space") == "register"
                                and output.get("register_name")]}
        try:
            ref = path.relative_to(root).as_posix()
        except ValueError:
            ref = path.as_posix()
        return {"capture_ref": ref + "#/listing_cfg/blocks", "cfg": cfg, "sites": sites}

    def has_nested(expr: object, predicate) -> bool:
        if isinstance(expr, dict):
            if predicate(expr):
                return True
            return any(has_nested(value, predicate) for value in expr.values())
        if isinstance(expr, list):
            return any(has_nested(value, predicate) for value in expr)
        return False

    def has_const(expr: object, value: int) -> bool:
        return has_nested(expr, lambda item: item.get("op") == "const" and item.get("value") == value)

    def has_input(expr: object, name: str) -> bool:
        return has_nested(expr, lambda item: item.get("op") == "input" and item.get("name") == name)

    def has_mul108_ecx(expr: object) -> bool:
        def is_index_mul(item: dict) -> bool:
            if item.get("op") != "mul":
                return False
            values = item.get("inputs", [])
            return (any(isinstance(value, dict) and value.get("op") == "const" and value.get("value") == 108
                        for value in values)
                    and any(has_input(value, "entry_ecx") for value in values))
        return has_nested(expr, is_index_mul)

    def is_initializer_row_load(expr: object, base: int, offset: int) -> bool:
        return (isinstance(expr, dict) and expr.get("op") == "load" and expr.get("width_bytes") == 4
                and has_mul108_ecx(expr) and has_const(expr, base + offset))

    def read_frame(side: str, role: str, expected: dict) -> tuple[dict, str]:
        path = root / ".tmp/toolchain-batch168-ammo-factory-call-frames" / expected["file"]
        doc = read_json(path)
        window = doc.get("window", {})
        context = doc.get("capture_context", {})
        expected_entry = sides[side]["initializer"]["entry"] if role == "initializer_frame" else sides[side]["factory"]["entry"]
        if (doc.get("schema") != "aio.native-call-frame-summary.v1"
                or doc.get("program") != sides[side]["program"]
                or window.get("entry_address", "").lower() != expected["window"]
                or window.get("entry_kind") != "explicit_WINDOW_ENTRY_not_assumed_function_entry"
                or window.get("call_site", "").lower() != expected["call_site"]
                or window.get("call_instruction", "").lower() != expected["call"].lower()
                or window.get("function_entry_assumed") is not False
                or context.get("cfg_entry_address", "").lower() != expected_entry
                or context.get("cfg_global_stop_reason") != "worklist_exhausted"
                or context.get("cfg_traversal_truncated") is not False):
            raise ValueError(f"{side}: {role} call-frame capture is incomplete or mismatched")
        try:
            ref = path.relative_to(root).as_posix()
        except ValueError:
            ref = path.as_posix()
        return doc, ref

    def read_stack0_float_constant(side: str) -> dict:
        expected = {
            "source": {"program": "cmbs_unpacked.exe", "folder": "cmbs",
                        "task": "source-ammo-ballistic-stack0-float-shift",
                        "file": "source-ammo-ballistic-stack0-float-shift.json", "address": "00baf668"},
            "target": {"program": "CM Shock Force 2.exe", "folder": "cmsf2",
                        "task": "host-ammo-ballistic-stack0-float-shift",
                        "file": "host-ammo-ballistic-stack0-float-shift.json", "address": "00bad098"},
        }[side]
        path = root / ".tmp/toolchain-batch169-ammo-ballistic-frame-constants/results" / expected["folder"] / "tasks" / expected["file"]
        doc = read_json(path)
        raw = bytes.fromhex(doc.get("raw_hex", ""))
        if (doc.get("schema") != "native-evidence-task-result-v1"
                or doc.get("task_id") != expected["task"] or doc.get("program") != expected["program"]
                or doc.get("kind") != "exact_read" or doc.get("status") != "captured"
                or doc.get("completeness") != "complete" or doc.get("read_status") != "complete"
                or doc.get("address", "").lower().removeprefix("0x") != expected["address"]
                or doc.get("read_length_bytes") != 8 or doc.get("bytes_read") != 8
                or len(raw) != 8 or raw.hex() != "000000000000f03f"):
            raise ValueError(f"{side}: stackword-0 double-1 exact-read capture is incomplete or mismatched")
        try:
            ref = path.relative_to(root).as_posix()
        except ValueError:
            ref = path.as_posix()
        return {"capture_ref": ref + "#/raw_hex", "address": f"0x{int(expected['address'], 16):08X}",
                "width_bytes": 8, "raw_hex": raw.hex(), "value": "IEEE-754 binary64 1.0"}

    output = {}
    for side, expected in sides.items():
        init = read_cfg(side, "initializer", expected["initializer"])
        factory = read_cfg(side, "factory", expected["factory"])
        ballistic = read_cfg(side, "ballistic", expected["ballistic"])
        init_frame, init_frame_ref = read_frame(side, "initializer_frame", expected["initializer_frame"])
        factory_frame, factory_frame_ref = read_frame(side, "factory_frame", expected["factory_frame"])
        stack0_float_constant = read_stack0_float_constant(side)

        if ("XMM5_Da" not in factory["sites"]["factory_plus40_float_input"]["register_outputs"]
                or "XMM0_Da" not in ballistic["sites"]["plus40_float_load"]["register_outputs"]):
            raise ValueError(f"{side}: +0x40 float load does not produce the expected XMM low-DWORD carrier")
        def output_extent(site: dict, name: str) -> tuple[int, int]:
            matches = [item for item in site.get("register_output_storage", [])
                       if item.get("register_name") == name]
            if len(matches) != 1 or type(matches[0].get("size_bytes")) is not int:
                raise ValueError(f"{side}: {name} does not have one exact typed output extent")
            try:
                return int(matches[0]["address_offset_hex"], 16), matches[0]["size_bytes"]
            except (TypeError, ValueError):
                raise ValueError(f"{side}: {name} has malformed typed output storage")
        xmm5_extent = output_extent(factory["sites"]["factory_plus40_float_input"], "XMM5_Da")
        if xmm5_extent[1] != 4:
            raise ValueError(f"{side}: XMM5_Da output is not a low DWORD")
        if "ECX" not in factory["sites"]["factory_plus30_dispatch_input"]["register_outputs"]:
            raise ValueError(f"{side}: +0x30 load does not produce ECX")
        ecx_extent = output_extent(factory["sites"]["factory_plus30_dispatch_input"], "ECX")
        if ecx_extent[1] != 4:
            raise ValueError(f"{side}: +0x30 ECX output is not a DWORD")
        plus40_displacement = expected["factory"]["anchors"]["factory_plus40_float_input"][3][0]
        plus40_offset = plus40_displacement - expected["initializer"]["row_base"]
        if plus40_offset != 0x40:
            raise ValueError(f"{side}: factory +0x40 operand does not resolve by base subtraction")
        plus30_displacement = expected["factory"]["anchors"]["factory_plus30_dispatch_input"][3][0]
        plus30_offset = plus30_displacement - expected["initializer"]["row_base"]
        if plus30_offset != 0x30:
            raise ValueError(f"{side}: factory +0x30 operand does not resolve by base subtraction")

        base = expected["initializer"]["row_base"]
        init_words = init_frame.get("stack_at_call_before_call_instruction", {}).get("words", [])
        init_regs = init_frame.get("register_carriers_at_call", {})
        edx_expr = init_regs.get("EDX", {}).get("expression")
        xmm3_expr = init_regs.get("XMM3_DA", {}).get("expression")
        if (len(init_words) != 1
                or init_words[0].get("stack_word_index") != 0
                or not is_initializer_row_load(init_words[0].get("value_expression"), base, 0x4c)
                or not is_initializer_row_load(edx_expr, base, 0x48)
                or not is_initializer_row_load(xmm3_expr, base, 0x44)
                or init_frame.get("unknown_operations") != []):
            raise ValueError(f"{side}: initializer call-frame expressions do not resolve the three source Ammo fields")

        factory_words = {item.get("stack_word_index"): item.get("value_expression")
                         for item in factory_frame.get("stack_at_call_before_call_instruction", {}).get("words", [])}
        factory_regs = factory_frame.get("register_carriers_at_call", {})
        edx_local = factory_regs.get("EDX", {}).get("expression")
        if (set(factory_words) != set(range(8))
                or factory_words.get(0) != {"op": "input", "name": "entry_xmm5_da", "width_bytes": 4}
                or not has_nested(factory_words.get(1), lambda item: item.get("op") == "load")
                or not has_input(factory_words.get(1), "entry_ebp") or not has_const(factory_words.get(1), 0xFFFFFFE0)
                or not has_nested(factory_words.get(2), lambda item: item.get("op") == "load")
                or not has_input(factory_words.get(2), "entry_ebx") or not has_const(factory_words.get(2), 8)
                or not has_nested(edx_local, lambda item: item.get("op") == "load")
                or not has_input(edx_local, "entry_ebp") or not has_const(edx_local, 0xFFFFFFDC)):
            raise ValueError(f"{side}: factory frame does not preserve the captured +0x44/+0x48/+0x4C argument locations")

        plus40_load_address = int(factory["sites"]["factory_plus40_float_input"]["address"], 16)
        plus30_load_address = int(factory["sites"]["factory_plus30_dispatch_input"]["address"], 16)
        factory_window_address = int(expected["factory_frame"]["window"], 16)
        def check_register_carry(load_address: int, end_address: int, extent: tuple[int, int], label: str) -> dict:
            between = [instruction for block in factory["cfg"]["blocks"]
                       for instruction in block.get("instructions", [])
                       if load_address < int(instruction.get("address", "0"), 16) < end_address]
            writes, calls = [], []
            for instruction in between:
                for op in instruction.get("instruction_pcode_operand_snapshot", []):
                    opcode = op.get("opcode")
                    if opcode in ("CALL", "CALLIND", "CALLOTHER"):
                        calls.append({"address": instruction.get("address"), "opcode": opcode})
                    storage = op.get("output_storage_snapshot") or {}
                    if storage.get("address_space") != "register":
                        continue
                    try:
                        out_start = int(str(storage.get("address_offset_hex", "0")), 16)
                        out_width = storage.get("size_bytes")
                    except (TypeError, ValueError):
                        continue
                    if type(out_width) is int and out_start < extent[0] + extent[1] and out_start + out_width > extent[0]:
                        writes.append(instruction.get("address"))
            bypass = []
            for edge in factory["cfg"].get("edges", []):
                try:
                    edge_from = int(str(edge.get("from_instruction_address", "0")), 16)
                    edge_to = int(str(edge.get("to_address", "0")), 16)
                except (TypeError, ValueError):
                    continue
                if load_address < edge_to <= end_address and not (
                        load_address <= edge_from < end_address):
                    bypass.append(edge)
            if writes or calls or bypass:
                raise ValueError(f"{side}: {label} register value is not uniquely carried to the captured factory window")
            return {"from_instruction": f"0x{load_address:08X}",
                    "to_instruction": f"0x{end_address:08X}",
                    "register_storage_extent": {"address_offset_hex": hex(extent[0]), "size_bytes": extent[1]},
                    "intervening_register_writes": writes, "intervening_calls": calls,
                    "incoming_edges_bypassing_load": bypass}
        factory_call_address = int(expected["factory"]["anchors"]["factory_ballistic_call"][0], 16)
        xmm5_carry = check_register_carry(plus40_load_address, factory_window_address, xmm5_extent, "XMM5_Da +0x40")
        ecx_carry = check_register_carry(plus30_load_address, factory_call_address, ecx_extent, "ECX +0x30")

        frame_unknowns = {role: doc.get("unknown_operations", [])
                          for role, doc in (("initializer", init_frame), ("factory", factory_frame))}
        output[side] = {
            "program": expected["program"],
            "initializer_cfg_ref": init["capture_ref"], "factory_cfg_ref": factory["capture_ref"],
            "ballistic_cfg_ref": ballistic["capture_ref"],
            "initializer_call_frame_ref": init_frame_ref,
            "factory_call_frame_ref": factory_frame_ref,
            "row_base": f"0x{base:08X}", "row_stride_bytes": 0x6c,
            "plus40_factory_row_offset_bytes": plus40_offset,
            "source_fields": {"plus44": init["sites"]["initializer_plus44"],
                              "plus48": init["sites"]["initializer_plus48"],
                              "plus4c": init["sites"]["initializer_plus4c"]},
            "plus40_factory_row_load": factory["sites"]["factory_plus40_float_input"],
            "factory_handoff_sites": factory["sites"],
            "ballistic_consumers": ballistic["sites"],
            "initializer_frame_field_expressions": {
                "plus44_float_register": init_regs["XMM3_DA"]["expression"],
                "plus48_edx": edx_expr,
                "plus4c_stack_word0": init_words[0]["value_expression"],
            },
            "factory_frame_stack_word0_plus40_xmm5_low32": factory_words[0],
            "plus40_xmm5_window_carry": xmm5_carry,
            "plus30_ecx_to_ballistic_call_carry": ecx_carry,
            "ballistic_stack0_double_one_constant": stack0_float_constant,
            "factory_frame_stack_word1_plus44_carrier": factory_words[1],
            "factory_frame_stack_word2_plus4c_carrier": factory_words[2],
            "factory_frame_edx_plus48_carrier": edx_local,
            "frame_unknown_operations_preserved": frame_unknowns,
            "callee_scope": "captured ballistic function and these linked scalar inputs only; its callees are not closed",
            "plus40_role": "captured factory row float loaded to XMM5_Da, passed as factory frame stackword0, and read as ballistic stackword0 at [EBP+8]; paired double-1 exact reads are equal, but no complete formula is claimed",
            "plus30_role": "raw Ammo +0x30 DWORD loaded into ECX, carried without intervening register writes/calls to the direct ballistic call, then copied ECX->ESI and compared with 0xB in the paired ballistic entry; this is only a dispatch input, not a global enum or identity",
            "plus30_ballistic_dispatch_sites": {key: ballistic["sites"][key]
                                                for key in ("plus30_dispatch_copy", "plus30_kind_compare", "plus30_kind_branch")},
            "plus40_float_constant": stack0_float_constant,
            "plus48_role": "captured entry-EDX value tested as a zero/nonzero counter-path predicate; not a global child Ammo ID",
            "plus4c_role": "captured third ballistic stack argument compared as a count/threshold DWORD; not a global child Ammo ID",
            "other_inputs_not_projected": ["other state, paths, and callees"],
            "other_plus48_consumers_unknown_including_descriptor17_child_index_path": True,
            "selection_is_not_smallarm_initializer_coverage": True,
            "source_stage": "static captured rows",
            "target_row_identity_assigned": False,
            "runtime_behavior_established": False,
        }
    return {
        "scope": "paired initializer -> Ammo factory -> ballistic linked input path for four zero source DWORDs plus exact raw +0x30 dispatch-input preservation",
        "side_evidence": output,
        "zero_input_offsets_bytes": [0x40, 0x44, 0x48, 0x4c],
        "raw_dispatch_input_offset_bytes": 0x30,
        "target_conditions": {"target_same_four_inputs_zero": True,
                              "same_consumer_context_required": True,
                              "target_ammo_identity_assigned": False,
                              "runtime_ready": False},
        "complete_ammo_row_or_all_consumer_equivalence": False,
        "smallarm_initializer_coverage_claimed": False,
        "unproved": ["other +0x30/+0x40/+0x44/+0x48/+0x4C consumers and other Ammo fields",
                     "descriptor-17 path that may interpret +0x48 as a child index",
                     "factory/ballistic callees and runtime behavior",
                     "target Ammo identity, registration, and allocation"],
    }


def _ammo_replacement_table_fields_evidence(root: Path) -> dict:
    """Validate the paired Ammo replacement CFG's zero +0x64 early return."""
    specs = {
        "source": {
            "program": "cmbs_unpacked.exe", "folder": "cmbs",
            "task_id": "source-ammo-replacement-cfg", "entry": "005c50f0",
            "table_base": 0x00C047F0, "bound_cmp": "005c5101", "bound_branch": "005c5106",
            "row_stride": "005c5108",
            "plus64_load": "005c510b", "zero_test": "005c5111", "zero_branch": "005c5113",
            "branch_target": "005c5131", "branch_fallthrough": "005c5115",
            "plus60_load": "005c5115", "plus5c_load": "005c5125",
            "exit_next": "005c5132", "return": "005c5134",
            "cfg_file": "source-ammo-replacement-cfg.json",
        },
        "host": {
            "program": "CM Shock Force 2.exe", "folder": "cmsf2",
            "task_id": "host-ammo-replacement-cfg", "entry": "005bed70",
            "table_base": 0x00C02940, "bound_cmp": "005bed81", "bound_branch": "005bed86",
            "row_stride": "005bed88",
            "plus64_load": "005bed8b", "zero_test": "005bed91", "zero_branch": "005bed93",
            "branch_target": "005bedb1", "branch_fallthrough": "005bed95",
            "plus60_load": "005bed95", "plus5c_load": "005beda5",
            "exit_next": "005bedb2", "return": "005bedb4",
            "cfg_file": "host-ammo-replacement-cfg.json",
        },
    }
    index_doc = read_json(root / "db/derived/equipment/native_function_evidence_index.json")
    if index_doc.get("schema") != "aio.native-function-evidence-index.v1":
        raise ValueError("expected current native function evidence index")
    inventory = read_json(root / "db/derived/equipment/native_ammo_table_reference_inventory.json")
    if inventory.get("schema") != "aio.native-ammo-table-reference-inventory.v1":
        raise ValueError("expected current native Ammo physical table reference inventory")

    def instructions(cfg: dict) -> tuple[dict[str, dict], dict[str, str]]:
        by_address, address_to_block = {}, {}
        for block in cfg.get("blocks", []):
            start = block.get("start_address")
            for ins in block.get("instructions", []):
                address = ins.get("address")
                if not address or address in by_address:
                    raise ValueError(f"duplicate or missing instruction address in CFG: {address}")
                by_address[address] = ins
                address_to_block[address] = start
        return by_address, address_to_block

    def op_storage(op: dict, role: str) -> dict | None:
        return op.get("output_storage_snapshot") if role == "out" else None

    def const_value(storage: dict) -> int | None:
        if storage.get("is_constant") is not True:
            return None
        return int(storage.get("constant_hex", "0"), 16)

    def opcode_ops(ins: dict, opcode: str) -> list[dict]:
        ops = ins.get("instruction_pcode_operand_snapshot")
        if not isinstance(ops, list) or not ops:
            raise ValueError(f"missing typed P-code operand snapshot at {ins.get('address')}")
        return [op for op in ops if op.get("opcode") == opcode]

    def reg(storage: dict, name: str) -> bool:
        return (storage.get("address_space") == "register"
                and storage.get("register_name") == name)

    def typed_row_load(ins: dict, row_offset: int, table_base: int,
                       dest: str | None) -> None:
        adds = opcode_ops(ins, "INT_ADD")
        loads = opcode_ops(ins, "LOAD")
        copies = opcode_ops(ins, "COPY")
        if len(adds) != 1 or len(loads) != 1 or len(copies) != 1:
            raise ValueError(f"typed row-load P-code shape mismatch at {ins.get('address')}")
        add, load, copy = adds[0], loads[0], copies[0]
        add_inputs = add.get("input_storage_snapshots", [])
        load_inputs = load.get("input_storage_snapshots", [])
        copy_inputs = copy.get("input_storage_snapshots", [])
        add_out = op_storage(add, "out")
        load_out = op_storage(load, "out")
        copy_out = op_storage(copy, "out")
        if (len(add_inputs) != 2 or not reg(add_inputs[0]["storage_snapshot"], "EDX")
                or const_value(add_inputs[1]["storage_snapshot"]) != table_base + row_offset
                or len(load_inputs) != 2
                or const_value(load_inputs[0]["storage_snapshot"]) != 0x1A1
                or load_inputs[1]["storage_snapshot"] != add_out
                or not load_out or load_out.get("size_bytes") != 4 or len(copy_inputs) != 1
                or copy_inputs[0]["storage_snapshot"] != load_out
                or not copy_out
                or (dest is not None and not reg(copy_out, dest))):
            raise ValueError(f"typed table row+0x{row_offset:X} LOAD chain mismatch at {ins.get('address')}")
        if dest is None:
            compares = opcode_ops(ins, "INT_LESS")
            if (len(compares) != 1
                    or not reg(compares[0].get("input_storage_snapshots", [])[0]["storage_snapshot"], "EBX")
                    or compares[0].get("input_storage_snapshots", [])[1]["storage_snapshot"] != copy_out):
                raise ValueError(f"typed row+0x{row_offset:X} compare operand chain mismatch at {ins.get('address')}")

    def validate_side(side: str, spec: dict) -> dict:
        cfg_path = (root / ".tmp/toolchain-batch80-ammo-replacement-consumers/results"
                    / spec["folder"] / "tasks" / spec["cfg_file"])
        doc = read_json(cfg_path)
        if (doc.get("schema") != "native-evidence-task-result-v1"
                or doc.get("program") != spec["program"]
                or doc.get("task_id") != spec["task_id"]
                or doc.get("status") != "captured"
                or doc.get("completeness") != "complete"):
            raise ValueError(f"{side}: replacement CFG capture identity/completeness mismatch")
        cfg = doc.get("listing_cfg", {})
        if (cfg.get("entry_address") != spec["entry"]
                or cfg.get("entry_function_status") != "defined_at_exact_entry"
                or cfg.get("traversal_truncated") is not False
                or cfg.get("blocks_captured") != 11
                or cfg.get("instructions_captured") != 29
                or cfg.get("unresolved_indirect_flows") != []
                or cfg.get("pending_work") != []):
            raise ValueError(f"{side}: replacement CFG is not the expected complete typed capture")
        indexed = [record for record in index_doc["records"]
                   if record.get("program") == spec["program"] and record.get("entry") == spec["entry"]
                   and record.get("view") == "listing_cfg"]
        if (len(indexed) != 1
                or indexed[0].get("completeness") != "complete"
                or indexed[0].get("instruction_count_captured") != 29
                or indexed[0].get("listing_truncated") is not False):
            raise ValueError(f"{side}: exact program/entry evidence index lacks complete replacement CFG")

        by_address, address_to_block = instructions(cfg)
        row_base = spec["table_base"]
        # The captured compare and unsigned branch establish the table bound.
        bound_cmp, bound_branch = by_address.get(spec["bound_cmp"]), by_address.get(spec["bound_branch"])
        bound_ops = opcode_ops(bound_cmp, "INT_LESS") if bound_cmp else []
        bound_inputs = bound_ops[0].get("input_storage_snapshots", []) if len(bound_ops) == 1 else []
        bound_value = const_value(bound_inputs[1]["storage_snapshot"]) if len(bound_inputs) == 2 else None
        bound_out = op_storage(bound_ops[0], "out") if len(bound_ops) == 1 else None
        branch_negates = opcode_ops(bound_branch, "BOOL_NEGATE") if bound_branch else []
        bound_cbranches = opcode_ops(bound_branch, "CBRANCH") if bound_branch else []
        if (not bound_cmp or not bound_branch or len(bound_ops) != 1 or len(bound_inputs) != 2
                or not reg(bound_inputs[0]["storage_snapshot"], "EAX") or bound_value is None
                or not reg(bound_out, "CF") or len(branch_negates) != 1 or len(bound_cbranches) != 1
                or branch_negates[0].get("input_storage_snapshots", [])[0]["storage_snapshot"] != bound_out
                or bound_cbranches[0].get("input_storage_snapshots", [])[1]["storage_snapshot"] != op_storage(branch_negates[0], "out")
                or bound_cbranches[0].get("input_storage_snapshots", [])[0]["storage_snapshot"].get("address_offset_hex")
                   != hex(int(spec["branch_target"], 16))):
            raise ValueError(f"{side}: typed CMP/JNC row bound is not proven")
        stride_ins = by_address.get(spec["row_stride"])
        sext_ops = opcode_ops(stride_ins, "INT_SEXT") if stride_ins else []
        mult_ops = opcode_ops(stride_ins, "INT_MULT") if stride_ins else []
        mult_inputs = mult_ops[0].get("input_storage_snapshots", []) if len(mult_ops) == 1 else []
        eax_sexts, stride_sexts = [], []
        for op in sext_ops:
            inputs = op.get("input_storage_snapshots", [])
            if len(inputs) == 1:
                source = inputs[0]["storage_snapshot"]
                if source.get("register_name") == "EAX":
                    eax_sexts.append(op_storage(op, "out"))
                if const_value(source) == 0x6c:
                    stride_sexts.append(op_storage(op, "out"))
        eax_sext = eax_sexts[0] if len(eax_sexts) == 1 else None
        stride_sext = stride_sexts[0] if len(stride_sexts) == 1 else None
        mult_out = op_storage(mult_ops[0], "out") if len(mult_ops) == 1 else None
        subpiece_ops = opcode_ops(stride_ins, "SUBPIECE") if stride_ins else []
        low_subpieces = [op for op in subpiece_ops
                         if len(op.get("input_storage_snapshots", [])) == 2
                         and const_value(op["input_storage_snapshots"][1]["storage_snapshot"]) == 0
                         and reg(op_storage(op, "out"), "EDX")]
        subpiece_inputs = low_subpieces[0].get("input_storage_snapshots", []) if len(low_subpieces) == 1 else []
        subpiece_out = op_storage(low_subpieces[0], "out") if len(low_subpieces) == 1 else None
        if (not eax_sext or not stride_sext
                or len(mult_inputs) != 2
                or not all(item["storage_snapshot"] in (eax_sext, stride_sext) for item in mult_inputs)
                or mult_inputs[0]["storage_snapshot"] == mult_inputs[1]["storage_snapshot"]
                or not mult_out or len(subpiece_inputs) != 2
                or subpiece_inputs[0]["storage_snapshot"] != mult_out
                or const_value(subpiece_inputs[1]["storage_snapshot"]) != 0
                or not reg(subpiece_out, "EDX") or subpiece_out.get("size_bytes") != 4):
            raise ValueError(f"{side}: typed row stride IMUL anchor mismatch")
        load_ins = by_address.get(spec["plus64_load"])
        if load_ins is None:
            raise ValueError(f"{side}: missing captured +0x64 load instruction")
        typed_row_load(load_ins, 0x64, row_base, "EAX")
        test_ins = by_address.get(spec["zero_test"])
        if test_ins is None or test_ins.get("text") != "TEST EAX,EAX":
            raise ValueError(f"{side}: missing +0x64 EAX zero-test instruction")
        and_ops = [op for op in opcode_ops(test_ins, "INT_AND")
                   if len(op.get("input_storage_snapshots", [])) == 2
                   and all(reg(item["storage_snapshot"], "EAX")
                           for item in op["input_storage_snapshots"])]
        and_out = op_storage(and_ops[0], "out") if len(and_ops) == 1 else None
        equal_ops = [op for op in opcode_ops(test_ins, "INT_EQUAL")
                     if len(op.get("input_storage_snapshots", [])) == 2 and and_out
                     and op["input_storage_snapshots"][0]["storage_snapshot"] == and_out
                     and const_value(op["input_storage_snapshots"][1]["storage_snapshot"]) == 0]
        signed_ops = [op for op in opcode_ops(test_ins, "INT_SLESS")
                      if len(op.get("input_storage_snapshots", [])) == 2 and and_out
                      and op["input_storage_snapshots"][0]["storage_snapshot"] == and_out
                      and const_value(op["input_storage_snapshots"][1]["storage_snapshot"]) == 0]
        if not and_out or len(equal_ops) != 1 or len(signed_ops) != 1:
            raise ValueError(f"{side}: typed P-code does not establish EAX == 0 / EAX < 0 flags")
        if (not reg(op_storage(equal_ops[0], "out"), "ZF")
                or not reg(op_storage(signed_ops[0], "out"), "SF")
                or not any(reg(op_storage(op, "out"), "OF")
                           and const_value(op["input_storage_snapshots"][0]["storage_snapshot"]) == 0
                           for op in opcode_ops(test_ins, "COPY") if op.get("input_storage_snapshots"))):
            raise ValueError(f"{side}: TEST typed ZF/SF outputs or OF=0 are not proven")

        branch = by_address.get(spec["zero_branch"])
        if branch is None or branch.get("text") != f"JLE 0x{spec['branch_target']}":
            raise ValueError(f"{side}: +0x64 signed zero-or-negative branch mismatch")
        not_equal_ops = opcode_ops(branch, "INT_NOTEQUAL")
        or_ops = opcode_ops(branch, "BOOL_OR")
        cbranch_ops = opcode_ops(branch, "CBRANCH")
        if (len(not_equal_ops) != 1 or len(or_ops) != 1 or len(cbranch_ops) != 1
                or not_equal_ops[0].get("input_storage_snapshots", [])[0]["storage_snapshot"].get("register_name") != "OF"
                or not_equal_ops[0].get("input_storage_snapshots", [])[1]["storage_snapshot"].get("register_name") != "SF"
                or or_ops[0].get("input_storage_snapshots", [])[0]["storage_snapshot"].get("register_name") != "ZF"
                or or_ops[0].get("input_storage_snapshots", [])[1]["storage_snapshot"] != op_storage(not_equal_ops[0], "out")
                or cbranch_ops[0].get("input_storage_snapshots", [])[1]["storage_snapshot"] != op_storage(or_ops[0], "out")
                or cbranch_ops[0].get("input_storage_snapshots", [])[0]["storage_snapshot"].get("address_offset_hex")
                   != hex(int(spec["branch_target"], 16))):
            raise ValueError(f"{side}: typed P-code does not establish signed JLE branch target")
        load_end = int(load_ins["address"], 16) + int(load_ins.get("length_bytes", 0))
        test_end = int(test_ins["address"], 16) + int(test_ins.get("length_bytes", 0))
        if (load_end != int(test_ins["address"], 16) or test_end != int(branch["address"], 16)
                or len({address_to_block.get(load_ins["address"]), address_to_block.get(test_ins["address"]),
                        address_to_block.get(branch["address"])}) != 1):
            raise ValueError(f"{side}: +0x64 LOAD/TEST/JLE are not contiguous in one CFG block")

        edges = cfg.get("edges", [])
        if not any(edge.get("from_instruction_address") == spec["zero_branch"]
                   and edge.get("to_address") == spec["branch_target"]
                   and edge.get("kind") == "conditional_static_target" for edge in edges):
            raise ValueError(f"{side}: CFG lacks JLE zero-branch target edge")
        if not any(edge.get("from_instruction_address") == spec["zero_branch"]
                   and edge.get("to_address") == spec["branch_fallthrough"]
                   and edge.get("kind") == "conditional_fallthrough" for edge in edges):
            raise ValueError(f"{side}: CFG lacks JLE positive-path fallthrough edge")

        target_block = spec["branch_target"]
        exit_blocks, todo = set(), [target_block]
        while todo:
            block_start = todo.pop()
            if block_start in exit_blocks:
                continue
            exit_blocks.add(block_start)
            block_ins = [ins for address, ins in by_address.items()
                         if address_to_block[address] == block_start]
            if not block_ins:
                raise ValueError(f"{side}: missing captured block on +0x64 early-exit path")
            if any(not isinstance(ins.get("instruction_pcode_operand_snapshot"), list)
                   or not ins["instruction_pcode_operand_snapshot"] for ins in block_ins):
                raise ValueError(f"{side}: missing typed P-code on +0x64 early-exit path")
            typed_ops = [op for ins in block_ins for op in ins.get("instruction_pcode_operand_snapshot", [])]
            if any(op.get("opcode") in ("CALL", "CALLIND", "CALLOTHER") for op in typed_ops):
                raise ValueError(f"{side}: +0x64 zero early-exit path unexpectedly calls a helper")
            for ins in block_ins:
                if ins.get("address") in (spec["plus60_load"], spec["plus5c_load"]):
                    raise ValueError(f"{side}: +0x64 early-exit path reads +0x60/+0x5C")
            if any(op.get("opcode") == "RETURN" for op in typed_ops):
                continue
            outgoing = [edge for edge in edges if edge.get("from_instruction_address") in by_address
                        and address_to_block[edge["from_instruction_address"]] == block_start]
            if any(edge.get("kind") not in ("fallthrough", "unconditional_static_target")
                   for edge in outgoing):
                raise ValueError(f"{side}: unknown/conditional edge on +0x64 early-exit path")
            if not outgoing:
                raise ValueError(f"{side}: early-exit block terminates without typed RETURN or known edge")
            for edge in edges:
                if (edge.get("from_instruction_address") in by_address
                        and address_to_block[edge["from_instruction_address"]] == block_start
                        and edge.get("kind") in ("fallthrough", "unconditional_static_target")):
                    todo.append(edge["to_address"])
        if not any(any(op.get("opcode") == "RETURN"
                       for ins in by_address.values() if address_to_block[ins["address"]] == block
                       for op in ins.get("instruction_pcode_operand_snapshot", [])) for block in exit_blocks):
            raise ValueError(f"{side}: +0x64 zero early-exit path does not reach a captured RET")
        return_ins = by_address.get(spec["return"])
        if (spec["exit_next"] not in exit_blocks or return_ins is None
                or not opcode_ops(return_ins, "RETURN")):
            raise ValueError(f"{side}: expected replacement early epilogue is incomplete")

        typed_row_load(by_address[spec["plus60_load"]], 0x60, row_base, "ECX")
        typed_row_load(by_address[spec["plus5c_load"]], 0x5c, row_base, None)
        # Confirm the positive-value branch reaches both post-sentinel loads.
        fallthrough_block = address_to_block[spec["branch_fallthrough"]]
        reachable, todo = set(), [fallthrough_block]
        while todo:
            block_start = todo.pop()
            if block_start in reachable:
                continue
            reachable.add(block_start)
            for edge in edges:
                if (edge.get("from_instruction_address") in by_address
                        and address_to_block[edge["from_instruction_address"]] == block_start
                        and edge.get("kind") in ("fallthrough", "conditional_static_target",
                                                  "conditional_fallthrough", "unconditional_static_target")):
                    todo.append(edge["to_address"])
        if (address_to_block[spec["plus60_load"]] not in reachable
                or address_to_block[spec["plus5c_load"]] not in reachable):
            raise ValueError(f"{side}: post-sentinel +0x60/+0x5C reads are absent from fallthrough CFG")

        physical_refs = inventory["sides"][side]["groups"]["physical_table"]["references"]
        expected_addr = f"{row_base + 0x64:08x}"
        anchor = [ref for ref in physical_refs
                  if ref.get("from") == spec["plus64_load"]
                  and ref.get("containing_function_entry") == spec["entry"]
                  and ref.get("row_offset_bytes") == 0x64
                  and ref.get("target", "").lower().removeprefix("0x") == expected_addr]
        if len(anchor) != 1:
            raise ValueError(f"{side}: physical table inventory lacks exact +0x64 owner/reference anchor")

        return {
            "program": spec["program"], "function_entry": spec["entry"],
            "cfg_ref": str(cfg_path.relative_to(root)).replace("\\", "/") + "#/listing_cfg",
            "function_evidence_index_ref": indexed[0]["evidence_ref"],
            "physical_plus64_reference_ref": anchor[0]["reference_ref"],
            "captured_instruction_count": cfg["instructions_captured"],
            "captured_block_count": cfg["blocks_captured"],
            "cfg_complete": True, "typed_pcode_load_test_branch_validated": True,
            "zero_branch_target": spec["branch_target"],
            "zero_path_reaches_ret_without_calls": True,
            "zero_path_excludes_plus60_plus5c_reads": True,
            "fallthrough_reaches_plus60_plus5c_reads": True,
            "table_row_bound_exclusive": bound_value,
            "row_stride_bytes": 0x6c,
            "field_roles": {
                "plus64": "replacement Ammo row ID loaded to EAX; signed <=0 exits without changing the input Ammo ID",
                "plus60": "signed threshold compared against the third input after +0x64 positive path",
                "plus5c": "signed threshold compared against the second input after +0x60 positive path",
            },
        }

    side_evidence = {side: validate_side(side, spec) for side, spec in specs.items()}
    return {
        "scope": "paired CMBS/CMSF2 replacement-chain consumer; +0x64 zero sentinel only",
        "side_evidence": side_evidence,
        "source_plus64_zero_rule": {
            "offset_bytes": 0x64, "width_bytes": 4, "value_u32": 0,
            "meaning": "no replacement row; captured signed JLE takes the early exit before +0x60/+0x5C reads",
            "source_identity_domain": "CMBS Ammo table row",
            "nonzero_source_plus64_action": "leave unprojected and report explicit CMBS row identity; no CMSF2 Ammo ID assignment",
        },
        "not_projected": [
            {"offset_bytes": 0x5c, "reason": "the zero +0x64 early-exit branch does not read this threshold"},
            {"offset_bytes": 0x60, "reason": "the zero +0x64 early-exit branch does not read this threshold"},
        ],
        "complete_ammo_row_or_target_identity_assigned": False,
        "runtime_ready": False,
    }


def _fixed_ordinal_role_constraint(root: Path, source_id: int, raw: bytes) -> dict:
    """Constrain the row's future role; physical node index remains unassigned."""
    evidence_path = root / "db/derived/equipment/native_ammo_key_lookup_consumers.json"
    ref = "db/derived/equipment/native_ammo_key_lookup_consumers.json#/ordinal_consumer_evidence"
    if not evidence_path.is_file():
        return {
            "status": "UNVERIFIED_EVIDENCE_MISSING",
            "scope": "future target row ordinal role only; no node-index allocation or row conversion",
            "source_row_first_dword": u32(raw, 0),
            "target_row_first_dword_589_allowed": None,
            "physical_target_node_index_assigned": False,
            "evidence_ref": ref,
        }

    document = read_json(evidence_path)
    evidence = document.get("ordinal_consumer_evidence")
    expected = {
        "schema": "aio.native-ammo-fixed-ordinal-consumer-evidence.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "consumer_pair_count": 1,
        "consumer_side_count": 2,
    }
    if not isinstance(evidence, dict) or any(evidence.get(key) != value
                                              for key, value in expected.items()):
        raise ValueError("fixed Ammo ordinal consumer evidence is malformed or mismatched")
    source, host = evidence.get("source", {}), evidence.get("host", {})
    marker = evidence.get("source_special_ordinal_requires_host_role", {})
    source_ordinal, host_ordinal = marker.get("source_ordinal"), marker.get("host_ordinal")
    if (source.get("special_row_ordinal") != source_ordinal
            or host.get("special_row_ordinal") != host_ordinal
            or source_ordinal != 566 or host_ordinal != 589
            or source.get("node_row_index_offset") != "0x10"
            or host.get("node_row_index_offset") != "0x10"
            or source.get("row_ordinal_offset") != "0x00"
            or host.get("row_ordinal_offset") != "0x00"
            or source.get("row_persistent_key_offset") != "0x10"
            or host.get("row_persistent_key_offset") != "0x10"
            or source.get("owner_cfg_status") != "worklist_exhausted"
            or host.get("owner_cfg_status") != "worklist_exhausted"
            or source.get("owner_cfg_truncated") is not False
            or host.get("owner_cfg_truncated") is not False
            or source.get("owner_cfg_blocks") != 57
            or host.get("owner_cfg_blocks") != 57
            or source.get("unresolved_indirect_flow_count") != 10
            or host.get("unresolved_indirect_flow_count") != 10
            or source.get("callee_traversal_complete") is not False
            or host.get("callee_traversal_complete") is not False
            or source.get("weight_constant", {}).get("raw_hex") != "22727a3c"
            or host.get("weight_constant", {}).get("raw_hex") != "22727a3c"):
        raise ValueError("fixed Ammo row-ordinal or physical-index evidence changed")

    row_ordinal = u32(raw, 0)
    if row_ordinal != source_id:
        return {
            "status": "UNVERIFIED_SOURCE_ROW_ORDINAL_MISMATCH",
            "scope": "future target row ordinal role only; no node-index allocation or row conversion",
            "source_ammo_id": source_id,
            "source_row_first_dword": row_ordinal,
            "target_row_first_dword_589_allowed": None,
            "physical_target_node_index_assigned": False,
            "evidence_ref": ref,
        }

    is_special = source_id == source_ordinal
    return {
        "status": "CAPTURED_LOCAL_ROLE_CONSTRAINT",
        "scope": "captured fixed-ordinal consumer path only; not a node-index assignment, row conversion, global mapping, or whole-function equivalence",
        "source_ammo_id": source_id,
        "source_row_first_dword": row_ordinal,
        "source_special_row_first_dword": source_ordinal,
        "host_special_row_first_dword": host_ordinal,
        "role": "special_fixed_weight_row" if is_special else "ordinary_row",
        "target_row_first_dword_589_allowed": is_special,
        "target_row_first_dword_requirement": (
            "must equal 589 to preserve special branch, unless a separately evidenced equivalent branch rewrite is made"
            if is_special else "must not equal 589; ordinary row must not take special branch"),
        "physical_node_index_field_offset_bytes": 0x10,
        "physical_target_node_index_assigned": False,
        "row_persistent_key_field_offset_bytes": 0x10,
        "physical_index_to_row_ordinal_relationship": "unassigned; node+0x10 selects a row, while the consumer compares that row's first DWORD",
        "allocation_or_rewrite_authorized": False,
        "source_consumer_entry": source.get("function_entry"),
        "host_consumer_entry": host.get("function_entry"),
        "source_unresolved_indirect_flow_count": source.get("unresolved_indirect_flow_count"),
        "host_unresolved_indirect_flow_count": host.get("unresolved_indirect_flow_count"),
        "callee_traversal_complete": False,
        "evidence_ref": ref,
    }


def _ammo_plus3c_integer_gate_evidence(root: Path) -> dict:
    """Validate the paired complete CFG/P-code gate consuming Ammo +0x3C."""
    specs = {
        "source": {
            "program": "cmbs_unpacked.exe", "folder": "cmbs",
            "entry": "005ba440", "table_base": 0x00C047F0,
            "load": "005ba889", "test": "005ba891", "branch": "005ba893",
            "load_text": "CVTTSS2SI ESI,dword ptr [ECX + 0xc0482c]",
            "branch_target": "005ba90f", "fallthrough": "005ba895",
            "function_file": ".tmp/toolchain-batch151-ammo-plus3c-truncation-consumers/results/cmbs/functions/005ba440_full-v1.json",
            "cfg_file": ".tmp/toolchain-batch151-ammo-plus3c-truncation-consumers/results/cmbs/tasks/source-ammo-plus3c-truncation-cfg.json",
            "reference_from": "005ba889", "reference_target": "00c0482c",
            "instruction_count": 455, "blocks": 85,
        },
        "host": {
            "program": "CM Shock Force 2.exe", "folder": "cmsf2",
            "entry": "005b42c0", "table_base": 0x00C02940,
            "load": "005b46ea", "test": "005b46f2", "branch": "005b46f4",
            "load_text": "CVTTSS2SI ESI,dword ptr [ECX + 0xc0297c]",
            "branch_target": "005b477a", "fallthrough": "005b46fa",
            "function_file": ".tmp/toolchain-batch151-ammo-plus3c-truncation-consumers/results/cmsf2/functions/005b42c0_full-v1.json",
            "cfg_file": ".tmp/toolchain-batch151-ammo-plus3c-truncation-consumers/results/cmsf2/tasks/host-ammo-plus3c-truncation-cfg.json",
            "reference_from": "005b46ea", "reference_target": "00c0297c",
            "instruction_count": 448, "blocks": 82,
        },
    }
    index_doc = read_json(root / "db/derived/equipment/native_function_evidence_index.json")
    inventory = read_json(root / "db/derived/equipment/native_ammo_table_reference_inventory.json")
    if (index_doc.get("schema") != "aio.native-function-evidence-index.v1"
            or inventory.get("schema") != "aio.native-ammo-table-reference-inventory.v1"):
        raise ValueError("expected current native function and physical Ammo reference evidence")

    def snapshots(ins: dict, opcode: str) -> list[dict]:
        ops = ins.get("instruction_pcode_operand_snapshot")
        if not isinstance(ops, list) or not ops:
            raise ValueError(f"missing typed P-code at {ins.get('address')}")
        return [op for op in ops if op.get("opcode") == opcode]

    def out(op: dict) -> dict | None:
        return op.get("output_storage_snapshot")

    def is_reg(storage: dict | None, name: str) -> bool:
        return (isinstance(storage, dict) and storage.get("address_space") == "register"
                and storage.get("register_name") == name)

    def const(storage: dict) -> int | None:
        if storage.get("is_constant") is not True:
            return None
        try:
            return int(storage.get("constant_hex", "0"), 16)
        except (TypeError, ValueError):
            return None

    side_evidence = {}
    for side, spec in specs.items():
        cfg_path = root / spec["cfg_file"]
        cfg_doc = read_json(cfg_path)
        cfg = cfg_doc.get("listing_cfg", {})
        if (cfg_doc.get("schema") != "native-evidence-task-result-v1"
                or cfg_doc.get("program") != spec["program"]
                or cfg_doc.get("status") != "captured"
                or cfg_doc.get("completeness") != "complete"
                or cfg.get("entry_address", "").lower() != spec["entry"]
                or cfg.get("entry_function_status") != "defined_at_exact_entry"
                or cfg.get("traversal_truncated") is not False
                or cfg.get("global_stop_reason") != "worklist_exhausted"
                or cfg.get("blocks_captured") != spec["blocks"]
                or cfg.get("instructions_captured") != spec["instruction_count"]
                or cfg.get("pending_work") != []):
            raise ValueError(f"{side}: +0x3C CFG capture is not complete at the expected entry")
        expected_cfg_ref = spec["cfg_file"].replace("\\", "/") + "#/listing_cfg"
        expected_full_ref = spec["function_file"].replace("\\", "/") + "#/function"
        indexed_cfg = [item for item in index_doc.get("records", [])
                       if item.get("program") == spec["program"]
                       and item.get("entry", "").lower() == spec["entry"]
                       and item.get("view") == "listing_cfg"
                       and item.get("evidence_ref", "").replace("\\", "/") == expected_cfg_ref]
        if (len(indexed_cfg) != 1 or indexed_cfg[0].get("completeness") != "complete"
                or indexed_cfg[0].get("instruction_count_captured") != spec["instruction_count"]
                or indexed_cfg[0].get("listing_truncated") is not False):
            raise ValueError(f"{side}: evidence index lacks exact complete +0x3C CFG")
        full_doc = read_json(root / spec["function_file"])
        function = full_doc.get("function", {})
        if (full_doc.get("schema") != "native-evidence-function-v1"
                or full_doc.get("program") != spec["program"]
                or full_doc.get("view") != "full-v1"
                or function.get("status") != "captured"
                or function.get("entry", "").lower() != spec["entry"]
                or function.get("listing_truncated") is not False
                or function.get("listing_instruction_count") != spec["instruction_count"]
                or len(function.get("listing", [])) != spec["instruction_count"]):
            raise ValueError(f"{side}: complete function Listing identity/count mismatch")

        by_address, block_by_address, pointer_by_address = {}, {}, {}
        for block_index, block in enumerate(cfg.get("blocks", [])):
            for instruction_index, ins in enumerate(block.get("instructions", [])):
                address = str(ins.get("address", "")).lower()
                if not address or address in by_address:
                    raise ValueError(f"{side}: duplicate or missing CFG instruction address")
                by_address[address] = ins
                block_by_address[address] = block.get("start_address", "").lower()
                pointer_by_address[address] = (
                    f"{spec['cfg_file']}#/listing_cfg/blocks/{block_index}/instructions/{instruction_index}")
        load, test, branch = (by_address.get(spec[key]) for key in ("load", "test", "branch"))
        if (not load or not test or not branch
                or load.get("text") != spec["load_text"]
                or test.get("text") != "TEST ESI,ESI"
                or branch.get("text") != f"JLE 0x{spec['branch_target']}"):
            raise ValueError(f"{side}: +0x3C CVTTSS2SI/TEST/JLE instruction sequence mismatch")
        if (block_by_address[spec["load"]] != block_by_address[spec["test"]]
                or block_by_address[spec["test"]] != block_by_address[spec["branch"]]
                or int(spec["load"], 16) + load.get("length_bytes", 0) != int(spec["test"], 16)
                or int(spec["test"], 16) + test.get("length_bytes", 0) != int(spec["branch"], 16)):
            raise ValueError(f"{side}: +0x3C conversion, TEST, and JLE are not consecutive in one block")

        add_ops, load_ops, trunc_ops = snapshots(load, "INT_ADD"), snapshots(load, "LOAD"), snapshots(load, "TRUNC")
        if len(add_ops) != 1 or len(load_ops) != 1 or len(trunc_ops) != 1:
            raise ValueError(f"{side}: +0x3C instruction typed P-code shape mismatch")
        add, load_op, trunc = add_ops[0], load_ops[0], trunc_ops[0]
        add_inputs = add.get("input_storage_snapshots", [])
        load_inputs = load_op.get("input_storage_snapshots", [])
        trunc_inputs = trunc.get("input_storage_snapshots", [])
        address_value, raw_value, integer_value = out(add), out(load_op), out(trunc)
        if (len(add_inputs) != 2 or not is_reg(add_inputs[0]["storage_snapshot"], "ECX")
                or const(add_inputs[1]["storage_snapshot"]) != spec["table_base"] + 0x3C
                or len(load_inputs) != 2 or const(load_inputs[0]["storage_snapshot"]) != 0x1A1
                or load_inputs[1]["storage_snapshot"] != address_value
                or not isinstance(raw_value, dict) or raw_value.get("size_bytes") != 4
                or len(trunc_inputs) != 1 or trunc_inputs[0]["storage_snapshot"] != raw_value
                or not is_reg(integer_value, "ESI") or integer_value.get("size_bytes") != 4):
            raise ValueError(f"{side}: typed +0x3C ECX/table-base LOAD/TRUNC dataflow mismatch")

        and_ops = snapshots(test, "INT_AND")
        less_ops = [op for op in snapshots(test, "INT_SLESS") if is_reg(out(op), "SF")]
        equal_ops = [op for op in snapshots(test, "INT_EQUAL") if is_reg(out(op), "ZF")]
        copies = snapshots(test, "COPY")
        and_matches = [op for op in and_ops
                       if len(op.get("input_storage_snapshots", [])) == 2
                       and all(is_reg(item["storage_snapshot"], "ESI")
                               for item in op["input_storage_snapshots"])]
        and_value = out(and_matches[0]) if len(and_matches) == 1 else None
        if (not and_value or len(less_ops) != 1 or len(equal_ops) != 1
                or len(less_ops[0].get("input_storage_snapshots", [])) != 2
                or less_ops[0]["input_storage_snapshots"][0]["storage_snapshot"] != and_value
                or const(less_ops[0]["input_storage_snapshots"][1]["storage_snapshot"]) != 0
                or not is_reg(out(less_ops[0]), "SF")
                or len(equal_ops[0].get("input_storage_snapshots", [])) != 2
                or equal_ops[0]["input_storage_snapshots"][0]["storage_snapshot"] != and_value
                or const(equal_ops[0]["input_storage_snapshots"][1]["storage_snapshot"]) != 0
                or not is_reg(out(equal_ops[0]), "ZF")
                or not any(is_reg(out(op), "OF") and op.get("input_storage_snapshots")
                           and const(op["input_storage_snapshots"][0]["storage_snapshot"]) == 0
                           for op in copies)):
            raise ValueError(f"{side}: typed TEST does not establish ESI signed and zero flags")
        notequal_ops, bool_or_ops, cbranch_ops = (snapshots(branch, op) for op in
                                                   ("INT_NOTEQUAL", "BOOL_OR", "CBRANCH"))
        if (len(notequal_ops) != 1 or len(bool_or_ops) != 1 or len(cbranch_ops) != 1
                or len(notequal_ops[0].get("input_storage_snapshots", [])) != 2
                or not is_reg(notequal_ops[0]["input_storage_snapshots"][0]["storage_snapshot"], "OF")
                or not is_reg(notequal_ops[0]["input_storage_snapshots"][1]["storage_snapshot"], "SF")
                or len(bool_or_ops[0].get("input_storage_snapshots", [])) != 2
                or not is_reg(bool_or_ops[0]["input_storage_snapshots"][0]["storage_snapshot"], "ZF")
                or bool_or_ops[0]["input_storage_snapshots"][1]["storage_snapshot"] != out(notequal_ops[0])
                or len(cbranch_ops[0].get("input_storage_snapshots", [])) != 2
                or cbranch_ops[0]["input_storage_snapshots"][1]["storage_snapshot"] != out(bool_or_ops[0])
                or cbranch_ops[0]["input_storage_snapshots"][0]["storage_snapshot"].get("address_space") != "ram"
                or cbranch_ops[0]["input_storage_snapshots"][0]["storage_snapshot"].get("address_offset_hex")
                   != hex(int(spec["branch_target"], 16))):
            raise ValueError(f"{side}: typed JLE must branch on BOOL_OR(ZF, OF!=SF) to the captured target")
        edges = cfg.get("edges", [])
        if (not any(edge.get("from_instruction_address", "").lower() == spec["branch"]
                    and edge.get("to_address", "").lower() == spec["branch_target"]
                    and edge.get("kind") == "conditional_static_target" for edge in edges)
                or not any(edge.get("from_instruction_address", "").lower() == spec["branch"]
                            and edge.get("to_address", "").lower() == spec["fallthrough"]
                            and edge.get("kind") == "conditional_fallthrough" for edge in edges)):
            raise ValueError(f"{side}: CFG lacks the captured JLE target/fallthrough pair")

        listing = {item.get("address", "").lower(): item.get("text")
                   for item in function["listing"]}
        if any(listing.get(address) != by_address[address].get("text")
               for address in (spec["load"], spec["test"], spec["branch"])):
            raise ValueError(f"{side}: typed CFG anchors disagree with complete native Listing")
        physical_refs = inventory["sides"][side]["groups"]["physical_table"]["references"]
        expected_target = f"{spec['table_base'] + 0x3C:08x}"
        matches = [ref for ref in physical_refs
                   if ref.get("from", "").lower() == spec["reference_from"]
                   and ref.get("target", "").lower().removeprefix("0x") == expected_target
                   and ref.get("containing_function_entry", "").lower() == spec["entry"]
                   and ref.get("row_offset_bytes") == 0x3C
                   and ref.get("classification", {}).get("field_width_bytes") == 4]
        if len(matches) != 1:
            raise ValueError(f"{side}: physical table inventory lacks exact Ammo +0x3C reference")
        full_entry = [item for item in index_doc.get("records", [])
                      if item.get("program") == spec["program"]
                      and item.get("entry", "").lower() == spec["entry"]
                      and item.get("view") == "full_listing"
                      and item.get("evidence_ref", "").replace("\\", "/") == expected_full_ref]
        if len(full_entry) != 1 or full_entry[0].get("listing_truncated") is not False:
            raise ValueError(f"{side}: evidence index lacks exact complete function Listing")
        side_evidence[side] = {
            "program": spec["program"], "function_entry": spec["entry"],
            "function_evidence_ref": full_entry[0]["evidence_ref"],
            "cfg_ref": str(cfg_path.relative_to(root)).replace("\\", "/") + "#/listing_cfg",
            "cfg_evidence_index_ref": indexed_cfg[0]["evidence_ref"],
            "physical_reference_ref": matches[0]["reference_ref"],
            "row_offset_bytes": 0x3C, "field_width_bytes": 4,
            "instruction_count": cfg["instructions_captured"],
            "block_count": cfg["blocks_captured"], "cfg_complete": True,
            "unresolved_indirect_call_count_elsewhere_in_function": len(cfg.get("unresolved_indirect_flows", [])),
            "load_test_branch_refs": [pointer_by_address[spec[key]] for key in ("load", "test", "branch")],
            "load_test_branch_addresses": [spec["load"], spec["test"], spec["branch"]],
            "field_effect": "LOAD 4B float32, CVTTSS2SI to signed ESI, then JLE branch; projection preserves source float32 raw bits",
            "target_identity_assigned": False,
        }
    return {
        "scope": "paired source/host +0x3C float32 threshold gate only",
        "side_evidence": side_evidence,
        "projection_rule": {
            "offset_bytes": 0x3C, "width_bytes": 4,
            "preserve_source_raw_float32_bits": True,
            "consumer_integer_conversion_written_back": False,
            "zero_value_does_not_assign_host_identity": True,
            "source_row_identity_remains_unmapped_without_existing_mapping": True,
        },
        "complete_ammo_row_or_target_identity_assigned": False,
        "runtime_ready": False,
    }


def _ammo_plus50_byte_clamp_gate_evidence(root: Path) -> dict:
    """Validate the paired one-byte +0x50 clamp gate in complete native CFGs."""
    specs = {
        "source": {
            "program": "cmbs_unpacked.exe", "entry": "005bb220", "table": 0x00C047F0,
            "cfg": ".tmp/toolchain-batch148-ammo-scalar-link-consumers/results/cmbs/tasks/source-ammo-scalar-link-005bb220-cfg.json",
            "full": ".tmp/toolchain-batch148-ammo-scalar-link-consumers/results/cmbs/functions/005bb220_full-v1.json",
            "compare": "005bb29b", "load": "005bb2a2", "branch": "005bb2a5",
            "target": "005bb2b1", "clamp": ["005bb2a7", "005bb2ac", "005bb2ae"],
            "reference_from": "005bb29b",
        },
        "host": {
            "program": "CM Shock Force 2.exe", "entry": "005b5090", "table": 0x00C02940,
            "cfg": ".tmp/toolchain-batch148-ammo-scalar-link-consumers/results/cmsf2/tasks/host-ammo-scalar-link-005b5090-cfg.json",
            "full": ".tmp/toolchain-batch148-ammo-scalar-link-consumers/results/cmsf2/functions/005b5090_full-v1.json",
            "compare": "005b510b", "load": "005b5112", "branch": "005b5115",
            "target": "005b5121", "clamp": ["005b5117", "005b511c", "005b511e"],
            "reference_from": "005b510b",
        },
    }
    index_doc = read_json(root / "db/derived/equipment/native_function_evidence_index.json")
    inventory = read_json(root / "db/derived/equipment/native_ammo_table_reference_inventory.json")
    if (index_doc.get("schema") != "aio.native-function-evidence-index.v1"
            or inventory.get("schema") != "aio.native-ammo-table-reference-inventory.v1"):
        raise ValueError("expected current native function and physical Ammo reference evidence")

    def one_op(ins: dict, opcode: str) -> dict:
        matches = [op for op in ins.get("instruction_pcode_operand_snapshot", [])
                   if op.get("opcode") == opcode]
        if len(matches) != 1:
            raise ValueError(f"{ins.get('address')}: expected one typed {opcode}")
        return matches[0]

    def reg(storage: dict | None, name: str, width: int | None = None) -> bool:
        return (isinstance(storage, dict) and storage.get("address_space") == "register"
                and storage.get("register_name") == name
                and (width is None or storage.get("size_bytes") == width))

    def constant(storage: dict | None) -> int | None:
        if not isinstance(storage, dict) or storage.get("is_constant") is not True:
            return None
        try:
            return int(storage.get("constant_hex", "0"), 16)
        except (TypeError, ValueError):
            return None

    sides = {}
    for side, spec in specs.items():
        cfg_doc = read_json(root / spec["cfg"])
        cfg = cfg_doc.get("listing_cfg", {})
        if (cfg_doc.get("schema") != "native-evidence-task-result-v1"
                or cfg_doc.get("program") != spec["program"]
                or cfg_doc.get("status") != "captured"
                or cfg_doc.get("completeness") != "complete"
                or cfg.get("entry_address", "").lower() != spec["entry"]
                or cfg.get("entry_function_status") != "defined_at_exact_entry"
                or cfg.get("instructions_captured") != 65
                or cfg.get("traversal_truncated") is not False
                or cfg.get("global_stop_reason") != "worklist_exhausted"
                or cfg.get("pending_work") != []):
            raise ValueError(f"{side}: +0x50 CFG capture is not complete at the expected entry")
        expected_cfg_ref = spec["cfg"].replace("\\", "/") + "#/listing_cfg"
        expected_full_ref = spec["full"].replace("\\", "/") + "#/function"
        cfg_rows = [r for r in index_doc.get("records", [])
                    if r.get("program") == spec["program"]
                    and r.get("entry", "").lower() == spec["entry"]
                    and r.get("view") == "listing_cfg"
                    and r.get("evidence_ref", "").replace("\\", "/") == expected_cfg_ref]
        full_rows = [r for r in index_doc.get("records", [])
                     if r.get("program") == spec["program"]
                     and r.get("entry", "").lower() == spec["entry"]
                     and r.get("view") == "full_listing"
                     and r.get("evidence_ref", "").replace("\\", "/") == expected_full_ref]
        if (len(cfg_rows) != 1 or cfg_rows[0].get("completeness") != "complete"
                or cfg_rows[0].get("instruction_count_captured") != 65
                or cfg_rows[0].get("listing_truncated") is not False
                or len(full_rows) != 1 or full_rows[0].get("listing_truncated") is not False):
            raise ValueError(f"{side}: function evidence index lacks exact complete +0x50 captures")
        full_doc = read_json(root / spec["full"])
        function = full_doc.get("function", {})
        if (full_doc.get("schema") != "native-evidence-function-v1"
                or full_doc.get("program") != spec["program"]
                or full_doc.get("view") != "full-v1"
                or function.get("entry", "").lower() != spec["entry"]
                or function.get("listing_truncated") is not False
                or function.get("listing_instruction_count") != 65
                or len(function.get("listing", [])) != 65):
            raise ValueError(f"{side}: full native Listing identity/count mismatch")
        instruction_map = {}
        block_map = {}
        pointer_map = {}
        for block_pos, block in enumerate(cfg.get("blocks", [])):
            for ins_pos, ins in enumerate(block.get("instructions", [])):
                address = ins.get("address", "").lower()
                if not address or address in instruction_map:
                    raise ValueError(f"{side}: duplicate or missing CFG instruction address")
                instruction_map[address] = ins
                block_map[address] = block.get("start_address", "").lower()
                pointer_map[address] = (f"{spec['cfg']}#/listing_cfg/blocks/{block_pos}/instructions/{ins_pos}")
        cmp_ins, mov_ins, jz_ins = (instruction_map.get(spec[key]) for key in ("compare", "load", "branch"))
        # Keep native disassembly spelling exact while tolerating only its optional leading zeroes.
        expected_cmp = ("CMP byte ptr [EDI + 0xc04840],0x0" if side == "source"
                        else "CMP byte ptr [EDI + 0xc02990],0x0")
        expected_mov = ("MOV EAX,dword ptr [ESI + 0x58]" if side == "source"
                        else "MOV EAX,dword ptr [ESI + 0x50]")
        if (not cmp_ins or not mov_ins or not jz_ins
                or cmp_ins.get("text") != expected_cmp
                or mov_ins.get("text") != expected_mov
                or jz_ins.get("text") != f"JZ 0x{spec['target']}"
                or block_map[spec["compare"]] != block_map[spec["load"]]
                or block_map[spec["load"]] != block_map[spec["branch"]]
                or int(spec["compare"], 16) + cmp_ins.get("length_bytes", 0) != int(spec["load"], 16)
                or int(spec["load"], 16) + mov_ins.get("length_bytes", 0) != int(spec["branch"], 16)):
            raise ValueError(f"{side}: +0x50 compare/load/JZ sequence mismatch")
        cmp_add, cmp_load, cmp_sub = (one_op(cmp_ins, op) for op in ("INT_ADD", "LOAD", "INT_SUB"))
        cmp_copies = [op for op in cmp_ins.get("instruction_pcode_operand_snapshot", [])
                      if op.get("opcode") == "COPY"
                      and op.get("input_storage_snapshots", [{}])[0].get("storage_snapshot")
                          == cmp_load.get("output_storage_snapshot")]
        if len(cmp_copies) != 1:
            raise ValueError(f"{side}: typed byte compare lacks unique LOAD-to-COPY chain")
        cmp_sub_inputs = cmp_sub.get("input_storage_snapshots", [])
        if (len(cmp_sub_inputs) != 2
                or cmp_sub_inputs[0].get("storage_snapshot") != cmp_copies[0].get("output_storage_snapshot")
                or constant(cmp_sub_inputs[1].get("storage_snapshot")) != 0):
            raise ValueError(f"{side}: typed byte compare subtraction is not loaded byte minus zero")
        cmp_zf_ops = [op for op in cmp_ins.get("instruction_pcode_operand_snapshot", [])
                      if op.get("opcode") == "INT_EQUAL"
                      and reg(op.get("output_storage_snapshot"), "ZF", 1)]
        if len(cmp_zf_ops) != 1:
            raise ValueError(f"{side}: typed byte CMP lacks one ZF-producing INT_EQUAL")
        cmp_zf = cmp_zf_ops[0]
        add_inputs = cmp_add.get("input_storage_snapshots", [])
        load_inputs = cmp_load.get("input_storage_snapshots", [])
        cmp_out = cmp_zf.get("output_storage_snapshot")
        load_out = cmp_load.get("output_storage_snapshot")
        if (len(add_inputs) != 2 or not reg(add_inputs[0]["storage_snapshot"], "EDI")
                or constant(add_inputs[1]["storage_snapshot"]) != spec["table"] + 0x50
                or len(load_inputs) != 2 or constant(load_inputs[0]["storage_snapshot"]) != 0x1A1
                or load_inputs[1]["storage_snapshot"] != cmp_add.get("output_storage_snapshot")
                or not isinstance(load_out, dict) or load_out.get("size_bytes") != 1
                or cmp_zf.get("input_storage_snapshots", [{}])[0].get("storage_snapshot")
                   != cmp_sub.get("output_storage_snapshot")
                or constant(cmp_zf.get("input_storage_snapshots", [{}, {}])[1].get("storage_snapshot")) != 0
                or not reg(cmp_out, "ZF", 1)):
            raise ValueError(f"{side}: typed byte LOAD/CMP-zero/ZF dataflow mismatch")
        jump_ops = [op for op in jz_ins.get("instruction_pcode_operand_snapshot", [])
                    if op.get("opcode") == "CBRANCH"]
        if (len(jump_ops) != 1 or len(jump_ops[0].get("input_storage_snapshots", [])) != 2
                or not reg(jump_ops[0]["input_storage_snapshots"][1]["storage_snapshot"], "ZF", 1)
                or jump_ops[0]["input_storage_snapshots"][0]["storage_snapshot"].get("address_space") != "ram"
                or jump_ops[0]["input_storage_snapshots"][0]["storage_snapshot"].get("address_offset_hex")
                   != hex(int(spec["target"], 16))):
            raise ValueError(f"{side}: typed JZ does not consume CMP ZF at the captured target")
        clamp_listing = {item.get("address", "").lower(): item.get("text") for item in function["listing"]}
        clamp_text = ["MOV ECX,0x2", "CMP EAX,ECX", "CMOVL EAX,ECX"]
        if any(clamp_listing.get(address) != expected
               for address, expected in zip(spec["clamp"], clamp_text)):
            raise ValueError(f"{side}: complete Listing clamp branch does not match the captured gate")
        physical = inventory["sides"][side]["groups"]["physical_table"]["references"]
        target = f"{spec['table'] + 0x50:08x}"
        refs = [r for r in physical if r.get("from", "").lower() == spec["reference_from"]
                and r.get("target", "").lower().removeprefix("0x") == target
                and r.get("containing_function_entry", "").lower() == spec["entry"]
                and r.get("row_offset_bytes") == 0x50
                and r.get("physical_delta_bytes") == 0x50
                and r.get("classification", {}).get("field_width_bytes") == 4]
        if len(refs) != 1:
            raise ValueError(f"{side}: physical reference inventory lacks exact Ammo +0x50 byte reference")
        sides[side] = {
            "program": spec["program"], "function_entry": spec["entry"],
            "complete_cfg_ref": cfg_rows[0]["evidence_ref"],
            "complete_listing_ref": full_rows[0]["evidence_ref"],
            "compare_load_branch_cfg_refs": [pointer_map[spec[k]] for k in ("compare", "load", "branch")],
            "consumer_addresses": [spec["compare"], spec["load"], spec["branch"]],
            "clamp_listing_addresses": spec["clamp"],
            "physical_reference_ref": refs[0]["reference_ref"],
            "row_offset_bytes": 0x50, "typed_load_width_bytes": 1,
            "reference_encoded_address_operand_width_bytes": 4,
            "consumer_effect": "byte==0 takes JZ around min-2 clamp; nonzero falls through to CMP/CMOVL min-2 clamp",
            "callee_traversal_complete": False,
        }
    return {"scope": "paired source/host Ammo +0x50 single-byte clamp gate",
            "side_evidence": sides, "offset_bytes": 0x50, "width_bytes": 1,
            "copy_source_raw_byte_only": True,
            "following_three_bytes_projected": False,
            "identity_assigned": False, "runtime_ready": False}


def _ammo_plus34_gun_slot_case2_evidence(root: Path) -> dict:
    """Validate the paired Ammo +0x34 == 2 predicate and both captured edges."""
    specs = {
        "source": {
            "program": "cmbs_unpacked.exe", "entry": "005bdf80", "target": "005bdfea",
            "table": 0x00C047F0, "call": "005bdf8d", "imul": "005bdf93",
            "compare": "005bdf96", "branch": "005bdf9d", "fallthrough": "005bdf9f",
            "task": ".tmp/toolchain-batch6-primary-methods/results/cmbs/tasks/cmbs-gun-target-038.json",
            "vtable": ".tmp/toolchain-batch6-primary-methods/results/cmbs/tasks/cmbs-gun-slot-038.json",
            "index_cfg_ref": ".tmp/toolchain-batch6-primary-methods/results/cmbs/tasks/cmbs-gun-target-038.json#/listing_cfg",
            "index_view": "listing_cfg",
            "slot_target": "005bdf80",
        },
        "host": {
            "program": "CM Shock Force 2.exe", "entry": "005b7d60", "target": "005b7dc9",
            "table": 0x00C02940, "call": "005b7d6d", "imul": "005b7d73",
            "compare": "005b7d76", "branch": "005b7d7d", "fallthrough": "005b7d7f",
            "task": ".tmp/toolchain-batch6-primary-methods/results/cmsf2/tasks/cmsf2-gun-target-038.json",
            "vtable": ".tmp/toolchain-batch6-primary-methods/results/cmsf2/tasks/cmsf2-gun-slot-038.json",
            "index_cfg_ref": ".tmp/toolchain-batch6-primary-methods/results/cmsf2/tasks/cmsf2-gun-target-038.json#/listing_cfg",
            "index_view": "listing_cfg",
            "slot_target": "005b7d60",
        },
    }
    index_doc = read_json(root / "db/derived/equipment/native_function_evidence_index.json")
    inventory = read_json(root / "db/derived/equipment/native_ammo_table_reference_inventory.json")
    if (index_doc.get("schema") != "aio.native-function-evidence-index.v1"
            or inventory.get("schema") != "aio.native-ammo-table-reference-inventory.v1"):
        raise ValueError("expected current native function and physical Ammo reference evidence")

    def const(storage: dict | None) -> int | None:
        if not isinstance(storage, dict) or storage.get("is_constant") is not True:
            return None
        try:
            return int(storage.get("constant_hex", "0"), 16)
        except (TypeError, ValueError):
            return None

    def reg(storage: dict | None, name: str, width: int = 4) -> bool:
        return (isinstance(storage, dict) and storage.get("address_space") == "register"
                and storage.get("register_name") == name and storage.get("size_bytes") == width)

    sides = {}
    for side, spec in specs.items():
        task = read_json(root / spec["task"])
        cfg = task.get("listing_cfg", {})
        if (task.get("schema") != "native-evidence-task-result-v1"
                or task.get("program") != spec["program"] or task.get("status") != "captured"
                or task.get("completeness") != "complete"
                or cfg.get("entry_address", "").lower() != spec["entry"]
                or cfg.get("global_stop_reason") != "worklist_exhausted"
                or cfg.get("traversal_truncated") is not False or cfg.get("pending_work") != []
                or cfg.get("blocks_captured") != 13
                or cfg.get("instructions_captured") != (41 if side == "source" else 42)):
            raise ValueError(f"{side}: +0x34 Gun slot CFG capture is incomplete or mismatched")
        index_rows = [item for item in index_doc.get("records", [])
                      if item.get("program") == spec["program"]
                      and item.get("entry", "").lower() == spec["entry"]
                      and item.get("view") == spec["index_view"]
                      and item.get("evidence_ref", "").replace("\\", "/")
                          == spec["index_cfg_ref"].replace("\\", "/")]
        if (len(index_rows) != 1 or index_rows[0].get("completeness") != "complete"
                or index_rows[0].get("instruction_count_captured") != cfg["instructions_captured"]
                or index_rows[0].get("listing_truncated") is not False
                or not {spec["call"], spec["imul"], spec["compare"], spec["branch"]}
                       .issubset({a.lower() for a in index_rows[0].get("instruction_addresses", [])})):
            raise ValueError(f"{side}: evidence index does not select the exact complete +0x34 CFG")

        vtable_doc = read_json(root / spec["vtable"])
        cell = vtable_doc.get("vtable_cell", {})
        if (vtable_doc.get("schema") != "native-evidence-task-result-v1"
                or vtable_doc.get("program") != spec["program"]
                or vtable_doc.get("status") != "captured"
                or vtable_doc.get("completeness") != "complete"
                or cell.get("role") != "constructor-proven Gun vtable, bounded comparison slot"
                or cell.get("slot_offset_bytes") != 0x98
                or cell.get("status") != "captured"
                or cell.get("target_address", "").lower() != spec["slot_target"]
                or cell.get("matches_expected_target") is not True):
            raise ValueError(f"{side}: Gun comparison method lacks its captured vtable slot identity")

        by_address, block_by_address, refs_by_address = {}, {}, {}
        for block_index, block in enumerate(cfg.get("blocks", [])):
            for ins_index, ins in enumerate(block.get("instructions", [])):
                address = str(ins.get("address", "")).lower()
                if not address or address in by_address:
                    raise ValueError(f"{side}: duplicate or missing CFG instruction address")
                by_address[address] = ins
                block_by_address[address] = block.get("start_address", "").lower()
                refs_by_address[address] = (
                    f"{spec['task']}#/listing_cfg/blocks/{block_index}/instructions/{ins_index}")
        call, imul, compare, branch = (by_address.get(spec[k])
                                       for k in ("call", "imul", "compare", "branch"))
        if (not call or not imul or not compare or not branch
                or call.get("text") != "CALL dword ptr [EAX + 0x100]"
                or imul.get("text") != "IMUL EAX,EAX,0x6c"
                or compare.get("text") != f"CMP dword ptr [EAX + 0x{spec['table'] + 0x34:x}],0x2"
                or branch.get("text") != f"JZ 0x{spec['target']}"
                or len({block_by_address[spec[k]] for k in ("imul", "compare", "branch")}) != 1
                or any(int(left, 16) + by_address[left].get("length_bytes", 0) != int(right, 16)
                       for left, right in zip((spec["call"], spec["imul"], spec["compare"]),
                                              (spec["imul"], spec["compare"], spec["branch"])))):
            raise ValueError(f"{side}: getter/IMUL/+0x34 CMP/JZ chain mismatch")
        if not any(edge.get("from_instruction_address", "").lower() == spec["call"]
                   and edge.get("to_address", "").lower() == spec["imul"]
                   and edge.get("kind") == "call_fallthrough" for edge in cfg.get("edges", [])):
            raise ValueError(f"{side}: +0x100 getter call lacks captured fallthrough to row-index IMUL")

        call_ops = call.get("instruction_pcode_operand_snapshot", [])
        call_adds = [op for op in call_ops if op.get("opcode") == "INT_ADD"]
        call_loads = [op for op in call_ops if op.get("opcode") == "LOAD"]
        callinds = [op for op in call_ops if op.get("opcode") == "CALLIND"]
        if (len(call_adds) != 1 or len(call_loads) != 1 or len(callinds) != 1
                or len(call_adds[0].get("input_storage_snapshots", [])) != 2
                or not reg(call_adds[0]["input_storage_snapshots"][0]["storage_snapshot"], "EAX")
                or const(call_adds[0]["input_storage_snapshots"][1]["storage_snapshot"]) != 0x100
                or len(call_loads[0].get("input_storage_snapshots", [])) != 2
                or call_loads[0]["input_storage_snapshots"][1]["storage_snapshot"]
                   != call_adds[0].get("output_storage_snapshot")):
            raise ValueError(f"{side}: getter CALLIND is not fetched from vtable slot +0x100")

        muls = [op for op in imul.get("instruction_pcode_operand_snapshot", [])
                if op.get("opcode") == "INT_MULT"]
        sexts = [op for op in imul.get("instruction_pcode_operand_snapshot", [])
                 if op.get("opcode") == "INT_SEXT"]
        lows = [op for op in imul.get("instruction_pcode_operand_snapshot", [])
                if op.get("opcode") == "SUBPIECE"
                and reg(op.get("output_storage_snapshot"), "EAX")]
        if (len(muls) != 1 or len(sexts) < 2 or len(lows) != 1
                or len(muls[0].get("input_storage_snapshots", [])) != 2
                or not any(op.get("output_storage_snapshot")
                           == muls[0]["input_storage_snapshots"][0]["storage_snapshot"]
                           and op.get("input_storage_snapshots")
                           and reg(op["input_storage_snapshots"][0]["storage_snapshot"], "EAX")
                           for op in sexts)
                or not any(op.get("output_storage_snapshot")
                           == muls[0]["input_storage_snapshots"][1]["storage_snapshot"]
                           and op.get("input_storage_snapshots")
                           and const(op["input_storage_snapshots"][0]["storage_snapshot"]) == 0x6C
                           for op in sexts)
                or lows[0].get("input_storage_snapshots", [{}])[0].get("storage_snapshot")
                   != muls[0].get("output_storage_snapshot")
                or const(lows[0].get("input_storage_snapshots", [{}, {}])[1].get("storage_snapshot")) != 0
                or lows[0].get("output_storage_snapshot", {}).get("size_bytes") != 4):
            raise ValueError(f"{side}: typed getter-index * 0x6C row-stride calculation mismatch")

        adds = [op for op in compare.get("instruction_pcode_operand_snapshot", [])
                if op.get("opcode") == "INT_ADD"]
        loads = [op for op in compare.get("instruction_pcode_operand_snapshot", [])
                 if op.get("opcode") == "LOAD"]
        if (len(adds) != 1 or len(loads) != 1
                or len(adds[0].get("input_storage_snapshots", [])) != 2
                or not reg(adds[0]["input_storage_snapshots"][0]["storage_snapshot"], "EAX")
                or const(adds[0]["input_storage_snapshots"][1]["storage_snapshot"])
                   != spec["table"] + 0x34
                or len(loads[0].get("input_storage_snapshots", [])) != 2
                or const(loads[0]["input_storage_snapshots"][0]["storage_snapshot"]) != 0x1A1
                or loads[0]["input_storage_snapshots"][1]["storage_snapshot"]
                   != adds[0].get("output_storage_snapshot")
                or loads[0].get("output_storage_snapshot", {}).get("size_bytes") != 4):
            raise ValueError(f"{side}: +0x34 physical row offset / typed 4B LOAD mismatch")
        equalities = [op for op in compare.get("instruction_pcode_operand_snapshot", [])
                      if op.get("opcode") == "INT_EQUAL"
                      and reg(op.get("output_storage_snapshot"), "ZF", 1)]
        sub_ops = [op for op in compare.get("instruction_pcode_operand_snapshot", [])
                   if op.get("opcode") == "INT_SUB"]
        compare_copies = [op for op in compare.get("instruction_pcode_operand_snapshot", [])
                          if op.get("opcode") == "COPY"
                          and op.get("input_storage_snapshots", [{}])[0].get("storage_snapshot")
                              == loads[0].get("output_storage_snapshot")]
        if (len(equalities) != 1 or len(sub_ops) != 1 or len(compare_copies) != 1
                or len(sub_ops[0].get("input_storage_snapshots", [])) != 2
                or sub_ops[0]["input_storage_snapshots"][0]["storage_snapshot"]
                   != compare_copies[0].get("output_storage_snapshot")
                or const(sub_ops[0]["input_storage_snapshots"][1]["storage_snapshot"]) != 2
                or equalities[0].get("input_storage_snapshots", [{}])[0].get("storage_snapshot")
                   != sub_ops[0].get("output_storage_snapshot")
                or const(equalities[0].get("input_storage_snapshots", [{}, {}])[1].get("storage_snapshot")) != 0):
            raise ValueError(f"{side}: typed CMP does not test loaded +0x34 DWORD against 2")
        cbranches = [op for op in branch.get("instruction_pcode_operand_snapshot", [])
                     if op.get("opcode") == "CBRANCH"]
        if (len(cbranches) != 1 or len(cbranches[0].get("input_storage_snapshots", [])) != 2
                or not reg(cbranches[0]["input_storage_snapshots"][1]["storage_snapshot"], "ZF", 1)
                or cbranches[0]["input_storage_snapshots"][0]["storage_snapshot"].get("address_space") != "ram"
                or cbranches[0]["input_storage_snapshots"][0]["storage_snapshot"].get("address_offset_hex")
                   != hex(int(spec["target"], 16))):
            raise ValueError(f"{side}: case-2 JZ does not consume CMP ZF at captured target")
        edges = cfg.get("edges", [])
        if (not any(e.get("from_instruction_address", "").lower() == spec["branch"]
                    and e.get("to_address", "").lower() == spec["target"]
                    and e.get("kind") == "conditional_static_target" for e in edges)
                or not any(e.get("from_instruction_address", "").lower() == spec["branch"]
                           and e.get("to_address", "").lower() == spec["fallthrough"]
                           and e.get("kind") == "conditional_fallthrough" for e in edges)):
            raise ValueError(f"{side}: +0x34 branch CFG target/fallthrough edge mismatch")
        physical = inventory["sides"][side]["groups"]["physical_table"]["references"]
        expected = f"{spec['table'] + 0x34:08x}"
        refs = [r for r in physical if r.get("from", "").lower() == spec["compare"]
                and r.get("target", "").lower().removeprefix("0x") == expected
                and r.get("row_offset_bytes") == 0x34
                and r.get("instruction") == compare.get("text")]
        if len(refs) != 1 or refs[0].get("classification", {}).get("field_width_bytes") != 4:
            raise ValueError(f"{side}: physical inventory lacks exact +0x34 encoded-address reference")
        if (refs[0].get("containing_function_entry") not in (None, spec["entry"])):
            raise ValueError(f"{side}: +0x34 reference names a different containing function")
        sides[side] = {
            "program": spec["program"], "gun_vtable_method_entry": spec["entry"],
            "gun_vtable_method_slot_bytes": 0x98,
            "gun_vtable_cell_ref": spec["vtable"] + "#/vtable_cell",
            "complete_cfg_ref": spec["index_cfg_ref"],
            "instruction_count": cfg["instructions_captured"], "block_count": cfg["blocks_captured"],
            "getter_call_site": spec["call"], "getter_vtable_byte_offset": 0x100,
            "row_stride_imul_site": spec["imul"], "row_stride_bytes": 0x6C,
            "compare_site": spec["compare"], "branch_site": spec["branch"],
            "branch_target": spec["target"],
            "compare_instruction_ref": refs_by_address[spec["compare"]],
            "branch_instruction_ref": refs_by_address[spec["branch"]],
            "physical_reference_ref": refs[0]["reference_ref"],
            "row_offset_bytes": 0x34, "typed_load_width_bytes": 4,
            "reference_encoded_address_operand_width_bytes": 4,
            "consumer_effect": "Gun method getter slot +0x100 yields index; index*0x6C selects Ammo row; the +0x34 DWORD==2 predicate selects the captured true or fallthrough edge",
        }
    return {
        "scope": "paired constructor-proven Gun vtable comparison method; only the +0x34 DWORD==2 predicate and its captured true/fallthrough edges",
        "side_evidence": sides,
        "projection_rule": {"offset_bytes": 0x34, "width_bytes": 4,
                            "preserve_source_raw_dword": True,
                            "target_raw_must_equal_source_for_same_branch": True,
                            "enum_domain_or_value_mapping_established": False,
                            "initialization_semantics_established": False,
                            "target_ammo_identity_assigned": False},
        "runtime_ready": False,
    }


def _ammo_plus38_getter_consumer_evidence(root: Path, source_id: int,
                                          class_projection: dict) -> dict:
    """Validate the captured class-21 -> secondary-10 getter path."""
    if (class_projection.get("source_class38_index") != 21
            or class_projection.get("target_class38_index") != 21
            or class_projection.get("source_secondary_index") != 10
            or class_projection.get("target_secondary_index") != 10
            or class_projection.get("source_class_view_raw_hex")
            != class_projection.get("target_class_view_raw_hex")
            or class_projection.get("source_secondary_view_raw_hex")
            != class_projection.get("target_secondary_view_raw_hex")
            or class_projection.get("source_class_view_stride") != 120
            or class_projection.get("target_class_view_stride") != 120
            or class_projection.get("source_secondary_view_stride") != 32
            or class_projection.get("target_secondary_view_stride") != 32):
        raise ValueError("Ammo +0x38 getter path requires the exact class-21/secondary-10 payload pair")

    caller_specs = {
        "source": {
            "path": root / ".tmp/toolchain-batch51-primary-slot29-owner-context/results/cmbs/functions/006c23a0_full-v1.json",
            "program": "cmbs_unpacked.exe", "entry": "006c23a0",
            "expected": {
                "006c2409": "CALL 0x005bb1e0",
                "006c240e": "MOV EAX,dword ptr [EAX + 0x38]",
                "006c2411": "MOV ECX,EAX", "006c2413": "SHL ECX,0x4",
                "006c2416": "SUB ECX,EAX",
                "006c2418": "MOV EAX,dword ptr [ECX*0x8 + 0xa9c07c]",
                "006c241f": "SHL EAX,0x5", "006c2422": "ADD EAX,0xaf2470",
                "006c2427": "MOVUPS XMM1,xmmword ptr [EAX]",
                "006c242a": "MOVUPS XMM0,xmmword ptr [EAX + 0x10]",
                "006c242e": "PSRLDQ XMM1,0x8", "006c2433": "MOVD EAX,XMM1",
                "006c2437": "MOVUPS xmmword ptr [ESP + 0x20],XMM0",
                "006c243c": "TEST AL,AL",
            },
        },
        "host": {
            "path": root / ".tmp/toolchain-batch51-primary-slot29-owner-context/results/cmsf2/functions/006ba130_full-v1.json",
            "program": "CM Shock Force 2.exe", "entry": "006ba130",
            "expected": {
                "006ba199": "CALL 0x005b5050",
                "006ba19e": "MOV EAX,dword ptr [EAX + 0x38]",
                "006ba1a1": "MOV ECX,EAX", "006ba1a3": "SHL ECX,0x4",
                "006ba1a6": "SUB ECX,EAX",
                "006ba1a8": "MOV EAX,dword ptr [ECX*0x8 + 0xadbb14]",
                "006ba1af": "SHL EAX,0x5", "006ba1b2": "ADD EAX,0xadcfb0",
                "006ba1b7": "MOVUPS XMM1,xmmword ptr [EAX]",
                "006ba1ba": "MOVUPS XMM0,xmmword ptr [EAX + 0x10]",
                "006ba1be": "PSRLDQ XMM1,0x8", "006ba1c3": "MOVD EAX,XMM1",
                "006ba1c7": "MOVUPS xmmword ptr [ESP + 0x20],XMM0",
                "006ba1cc": "TEST AL,AL",
            },
        },
    }
    caller_refs = {}
    for side, spec in caller_specs.items():
        doc = read_json(spec["path"])
        function = doc.get("function", {})
        listing_rows = function.get("listing", [])
        if (doc.get("schema") != "native-evidence-function-v1"
                or doc.get("program") != spec["program"]
                or doc.get("view") != "full-v1"
                or function.get("status") != "captured"
                or function.get("entry", "").lower() != spec["entry"]
                or function.get("listing_truncated") is not False
                or function.get("listing_instruction_count") != len(listing_rows)):
            raise ValueError(f"{side}: +0x38 getter caller Listing is incomplete or mismatched")
        listing = {item.get("address", "").lower(): item.get("text") for item in listing_rows}
        if any(listing.get(address) != text for address, text in spec["expected"].items()):
            raise ValueError(f"{side}: +0x38 getter caller/load/vector Listing changed")
        addresses = [item.get("address", "").lower() for item in listing_rows]
        ordered_sites = list(spec["expected"])
        positions = [addresses.index(address) for address in ordered_sites]
        if positions != list(range(positions[0], positions[0] + len(positions))):
            raise ValueError(f"{side}: +0x38 getter-to-vector-read sequence is not contiguous in Listing")
        path_rows = listing_rows[positions[0]:positions[-1] + 1]
        if any(item.get("text", "").startswith("CALL ") for item in path_rows[1:]):
            raise ValueError(f"{side}: unexpected call interrupts the +0x38 vector read path")
        caller_refs[side] = {
            "program": spec["program"], "entry": spec["entry"],
            "listing_ref": str(spec["path"].relative_to(root)) + "#/function/listing",
            "instruction_count": len(listing_rows), "listing_truncated": False,
            "sites": spec["expected"],
        }

    getter_specs = {
        "source": {
            "path": root / ".tmp/toolchain-batch215-ammo-row-pointer-producers/source-005bb1e0.json",
            "program": "cmbs_unpacked.exe", "entry": "0x005BB1E0",
            "checks": {"0x005BB20D": ("imul", "6bc26c"),
                       "0x005BB210": ("add", "05f047c000"),
                       "0x005BB215": ("retn", "c20400")},
            "table_base": "0x00C047F0",
        },
        "host": {
            "path": root / ".tmp/toolchain-batch215-ammo-row-pointer-producers/host-005b5050.json",
            "program": "CM Shock Force 2.exe", "entry": "0x005B5050",
            "checks": {"0x005B507D": ("imul", "6bc26c"),
                       "0x005B5080": ("add", "054029c000"),
                       "0x005B5085": ("retn", "c20400")},
            "table_base": "0x00C02940",
        },
    }
    getter_refs = {}
    for side, spec in getter_specs.items():
        doc = read_json(spec["path"])
        cfg = doc.get("listing_cfg", {})
        instructions = {item.get("address", "").lower(): item
                        for block in cfg.get("blocks", [])
                        for item in block.get("instructions", [])}
        if (doc.get("schema") != "native-evidence-task-result-v1"
                or doc.get("program") != spec["program"]
                or doc.get("kind") != "listing_cfg" or doc.get("status") != "captured"
                or doc.get("completeness") != "bounded_capture"
                or cfg.get("entry_address", "").lower() != spec["entry"].lower()
                or cfg.get("instructions_captured") != 16
                or len(instructions) != 16
                or cfg.get("traversal_truncated") is not False
                or cfg.get("global_stop_reason") != "worklist_exhausted"
                or cfg.get("pending_work") != []):
            raise ValueError(f"{side}: Ammo row getter CFG is incomplete or mismatched")
        for address, (mnemonic, raw_bytes) in spec["checks"].items():
            item = instructions.get(address.lower())
            if (item is None or item.get("mnemonic", "").lower() != mnemonic
                    or item.get("instruction_bytes_hex", "").lower() != raw_bytes):
                raise ValueError(f"{side}: Ammo row getter return/stride instruction changed at {address}")
        getter_refs[side] = {
            "program": spec["program"], "entry": spec["entry"],
            "cfg_ref": str(spec["path"].relative_to(root)) + "#/listing_cfg",
            "instruction_count": 16, "traversal_truncated": False,
            "typed_pcode_available": doc.get("typed_pcode_available"),
            "row_stride_bytes": 108, "table_base": spec["table_base"],
            "pointer_return_sites": spec["checks"],
            "unresolved_indirect_getter_branch_remains": bool(cfg.get("unresolved_indirect_flows")),
        }

    source_secondary = bytes.fromhex(class_projection["source_secondary_view_raw_hex"])
    target_secondary = bytes.fromhex(class_projection["target_secondary_view_raw_hex"])
    if (len(bytes.fromhex(class_projection["source_class_view_raw_hex"])) != 120
            or len(bytes.fromhex(class_projection["target_class_view_raw_hex"])) != 120
            or len(source_secondary) != 32 or len(target_secondary) != 32):
        raise ValueError("Ammo +0x38 getter path has an unexpected captured class/secondary row width")
    return {
        "status": "CAPTURED_CLASS21_SECONDARY10_LOCAL_CONSUMER_PATH",
        "scope": "captured class-21 / secondary-10 pair on the paired getter-caller vector-read path only",
        "conditions": {
            "source_ammo_id_provenance": source_id,
            "source_plus38_class_index": 21,
            "prepared_host_plus38_class_index": 21,
            "source_class_plus4_secondary_index": 10,
            "host_class_plus4_secondary_index": 10,
            "class_view_bytes": 120, "class_view_raw_equal": True,
            "secondary_view_bytes": 32, "secondary_view_raw_equal": True,
            "source_secondary_byte_plus8": source_secondary[8],
            "host_secondary_byte_plus8": target_secondary[8],
            "source_host_plus8_zero_test_equal": (
                (source_secondary[8] == 0) == (target_secondary[8] == 0)),
            "target_ammo_identity_assigned": False,
            "other_class_indices_projected_by_this_evidence": False,
        },
        "consumer_listing_evidence": caller_refs,
        "getter_cfg_evidence": getter_refs,
        "addressing": {
            "class_entry_base_is_class_view_base_plus4": True,
            "class_view_stride_bytes": 120, "secondary_view_stride_bytes": 32,
            "secondary_vector_reads": [{"offset_bytes": 0, "width_bytes": 16},
                                       {"offset_bytes": 16, "width_bytes": 16}],
            "secondary_plus8_dword_extracted_by_psrldq8_and_movd": True,
            "test_al_checks_secondary_plus8_low_byte_for_zero": True,
            "source_class_view_ref": class_projection["source_class_capture_ref"],
            "target_class_view_ref": class_projection["target_class_capture_ref"],
            "source_secondary_view_ref": class_projection["source_secondary_capture_ref"],
            "target_secondary_view_ref": class_projection["target_secondary_capture_ref"],
        },
        "limits": [
            "The getter CFG contains an unresolved virtual +0x100 alternate branch; this evidence validates only the caller's captured direct getter call and local row return path.",
            "Equal captured class/secondary payloads support only class index 21 and secondary index 10; they do not establish a global class-index mapping or Ammo identity.",
        ],
    }


def _ammo_plus0_primary_list_lookup_evidence(root: Path) -> dict:
    """Validate the conditional Gun token-to-primary-cache lookup chain."""
    side_specs = {
        "source": {
            "program": "cmbs_unpacked.exe", "vtable_base": "00b9c2bc",
            "constructor": "analysis/porting_wave55_native_cmbs.json",
            "constructor_entry": "005bd100", "constructor_vptr": "005bd221",
            "constructor_vptr_text": "MOV dword ptr [EDI],0xb9c2bc",
            "derived_constructor_entry": "005c4b80", "derived_constructor_vptr": "005c4c4e",
            "derived_constructor_vptr_text": "MOV dword ptr [EBX],0xb9c700",
            "derived_vtable_base": "00b9c700",
            "derived_cells": {
                "slot75": {"file": ".tmp/toolchain-batch237-derived-gun-cells/source-derived-slot075.json",
                           "cell": "00b9c82c", "raw": "00d45b00"},
                "slot109": {"file": ".tmp/toolchain-batch237-derived-gun-cells/source-derived-slot109.json",
                            "cell": "00b9c8b4", "raw": "00d55b00"},
            },
            "slot75": {"file": ".tmp/toolchain-batch6-primary-methods/results/cmbs/tasks/cmbs-gun-slot-075.json",
                        "cell": "00b9c3e8", "raw": "00d45b00", "target": "005bd400"},
            "slot109": {"file": ".tmp/toolchain-batch6-primary-methods/results/cmbs/tasks/cmbs-gun-slot-109.json",
                         "cell": "00b9c470", "raw": "00d55b00", "target": "005bd500"},
            "methods": {
                "slot75": {"file": ".tmp/toolchain-batch6-primary-methods/results/cmbs/tasks/cmbs-gun-target-075.json",
                           "entry": "005bd400", "count": 30,
                           "anchors": {
                               "005bd400": "MOV EDX,dword ptr [ESP + 0x4]",
                               "005bd407": "CMP EDX,0x23b",
                               "005bd41e": "CMP EDX,0x23c",
                               "005bd428": "CALL dword ptr [EAX + 0x100]",
                               "005bd435": "CALL dword ptr [EAX + 0x1b4]",
                               "005bd43b": "MOV ECX,dword ptr [ESI + 0x64]",
                               "005bd445": "CMOVS EDX,EAX",
                               "005bd44b": "MOV ECX,dword ptr [0x00d7c3d8]",
                               "005bd451": "MOV EAX,dword ptr [ECX + EAX*0x4]",
                               "005bd454": "MOV EAX,dword ptr [EAX + EDX*0x4]",
                           }},
                "slot109": {"file": ".tmp/toolchain-batch6-primary-methods/results/cmbs/tasks/cmbs-gun-target-109.json",
                            "entry": "005bd500", "count": 17,
                            "anchors": {
                                "005bd500": "IMUL ECX,dword ptr [ECX + 0x64],0x2d8",
                                "005bd50e": "ADD ECX,0xbfa8d4",
                                "005bd514": "MOV EDX,dword ptr [ECX]",
                                "005bd516": "TEST EDX,EDX",
                                "005bd518": "JZ 0x005bd527",
                                "005bd51a": "CMP EDX,ESI",
                                "005bd51c": "JZ 0x005bd52a",
                                "005bd51e": "INC EAX",
                                "005bd51f": "ADD ECX,0xc",
                                "005bd522": "CMP EAX,0x18",
                                "005bd525": "JL 0x005bd514",
                                "005bd527": "OR EAX,0xffffffff",
                                "005bd52b": "RET 0x4",
                            }},
            },
            "outer": {"file": "analysis/porting_wave55_native_cmbs.json", "entry": "005bc9c0",
                      "anchors": {"005bc9ef": "MOV EDX,dword ptr [0x00d7c3d8]",
                                  "005bca77": "IMUL EBX,dword ptr [0x00dc00bc],0x2d8",
                                  "005bca81": "ADD EBX,0xbfa8b0",
                                  "005bca93": "MOV ECX,dword ptr [EBX + EAX*0x4 + 0x24]",
                                  "005bcac2": "CALL 0x005b7d50",
                                  "005bcad6": "MOV dword ptr [ECX],EAX"}},
            "call_owner": {"file": ".tmp/toolchain-batch215-ammo-row-pointer-producers/source-005bc5b0.json",
                           "entry": "005bc5b0", "count": 116,
                           "anchors": {"005bc5dd": ("mov", "8bd9"),
                                       "005bc670": ("imul", "6bcf6c"),
                                       "005bc673": ("push", "53"),
                                       "005bc674": ("add", "81c1f047c000"),
                                       "005bc67a": ("call", "e8e18a0000")}},
            "callee": {"file": ".tmp/toolchain-batch226-ammo-pointer-callees/source-005c5160-explicit.json",
                       "entry": "005c5160", "count": 194,
                       "anchors": {"005c518b": ("mov", "8bf1"),
                                   "005c5325": ("mov", "8b4d08"),
                                   "005c5328": ("push", "ff36"),
                                   "005c532a": ("mov", "8b01"),
                                   "005c532c": ("call", "ff902c010000"),
                                   "005c533d": ("mov", "8b10"),
                                   "005c533f": ("mov", "8bc8"),
                                   "005c5355": ("call", "ff12")}},
        },
        "host": {
            "program": "CM Shock Force 2.exe", "vtable_base": "00b9a534",
            "constructor": "analysis/porting_wave55_native_cmsf2.json",
            "constructor_entry": "005b6f60", "constructor_vptr": "005b7073",
            "constructor_vptr_text": "MOV dword ptr [EDI],0xb9a534",
            "derived_constructor_entry": "005be870", "derived_constructor_vptr": "005be941",
            "derived_constructor_vptr_text": "MOV dword ptr [EBX],0xb998d0",
            "derived_vtable_base": "00b998d0",
            "derived_cells": {
                "slot75": {"file": ".tmp/toolchain-batch237-derived-gun-cells/host-derived-slot075.json",
                           "cell": "00b999fc", "raw": "50725b00"},
                "slot109": {"file": ".tmp/toolchain-batch237-derived-gun-cells/host-derived-slot109.json",
                            "cell": "00b99a84", "raw": "50735b00"},
            },
            "slot75": {"file": ".tmp/toolchain-batch6-primary-methods/results/cmsf2/tasks/cmsf2-gun-slot-075.json",
                        "cell": "00b9a660", "raw": "50725b00", "target": "005b7250"},
            "slot109": {"file": ".tmp/toolchain-batch6-primary-methods/results/cmsf2/tasks/cmsf2-gun-slot-109.json",
                         "cell": "00b9a6e8", "raw": "50735b00", "target": "005b7350"},
            "methods": {
                "slot75": {"file": ".tmp/toolchain-batch6-primary-methods/results/cmsf2/tasks/cmsf2-gun-target-075.json",
                           "entry": "005b7250", "count": 30,
                           "anchors": {
                               "005b7250": "MOV EDX,dword ptr [ESP + 0x4]",
                               "005b7257": "CMP EDX,0x252",
                               "005b726e": "CMP EDX,0x253",
                               "005b7278": "CALL dword ptr [EAX + 0x100]",
                               "005b7285": "CALL dword ptr [EAX + 0x1b4]",
                               "005b728b": "MOV ECX,dword ptr [ESI + 0x5c]",
                               "005b7295": "CMOVS EDX,EAX",
                               "005b729b": "MOV ECX,dword ptr [0x00e59834]",
                               "005b72a1": "MOV EAX,dword ptr [ECX + EAX*0x4]",
                               "005b72a4": "MOV EAX,dword ptr [EAX + EDX*0x4]",
                           }},
                "slot109": {"file": ".tmp/toolchain-batch6-primary-methods/results/cmsf2/tasks/cmsf2-gun-target-109.json",
                            "entry": "005b7350", "count": 21,
                            "anchors": {
                                "005b7350": "MOV EAX,dword ptr [ECX + 0x5c]",
                                "005b7355": "SHL EAX,0x9",
                                "005b735d": "ADD EAX,0xbf3d64",
                                "005b7362": "MOV ECX,dword ptr [EAX]",
                                "005b7364": "TEST ECX,ECX",
                                "005b7366": "JZ 0x005b7375",
                                "005b7368": "CMP ECX,ESI",
                                "005b736a": "JZ 0x005b737c",
                                "005b736c": "INC EDX",
                                "005b736d": "ADD EAX,0xc",
                                "005b7370": "CMP EDX,0x18",
                                "005b7373": "JL 0x005b7362",
                                "005b7375": "OR EAX,0xffffffff",
                                "005b7379": "RET 0x4",
                            }},
            },
            "outer": {"file": "analysis/porting_wave55_native_cmsf2.json", "entry": "005b6800",
                      "anchors": {"005b682f": "MOV EDX,dword ptr [0x00e59834]",
                                  "005b68b7": "MOV EBX,dword ptr [0x00e9d53c]",
                                  "005b68c0": "ADD EBX,0xbf3d40",
                                  "005b68d3": "MOV ECX,dword ptr [EBX + EAX*0x4 + 0x24]",
                                  "005b6902": "CALL 0x005b2070",
                                  "005b6916": "MOV dword ptr [ECX],EAX"}},
            "call_owner": {"file": ".tmp/toolchain-batch215-ammo-row-pointer-producers/host-005b6440.json",
                           "entry": "005b6440", "count": 116,
                           "anchors": {"005b646d": ("mov", "8bd9"),
                                       "005b6500": ("imul", "6bcf6c"),
                                       "005b6503": ("push", "53"),
                                       "005b6504": ("add", "81c14029c000"),
                                       "005b650a": ("call", "e8d1880000")}},
            "callee": {"file": ".tmp/toolchain-batch226-ammo-pointer-callees/host-005bede0-explicit.json",
                       "entry": "005bede0", "count": 194,
                       "anchors": {"005bee0b": ("mov", "8bf1"),
                                   "005befa5": ("mov", "8b4d08"),
                                   "005befa8": ("push", "ff36"),
                                   "005befaa": ("mov", "8b01"),
                                   "005befac": ("call", "ff902c010000"),
                                   "005befbd": ("mov", "8b10"),
                                   "005befbf": ("mov", "8bc8"),
                                   "005befd5": ("call", "ff12")}},
        },
    }

    def check_cfg(path: str, program: str, entry: str, count: int,
                  anchors: dict[str, str]) -> str:
        doc = read_json(root / path)
        cfg = doc.get("listing_cfg", {})
        if (doc.get("schema") != "native-evidence-task-result-v1"
                or doc.get("program") != program or doc.get("kind") != "listing_cfg"
                or doc.get("status") != "captured"
                or doc.get("completeness") not in ("complete", "bounded_capture")
                or cfg.get("entry_address", "").lower().removeprefix("0x") != entry
                or cfg.get("instructions_captured") != count
                or cfg.get("traversal_truncated") is not False
                or cfg.get("global_stop_reason") != "worklist_exhausted"
                or cfg.get("pending_work", []) != []):
            raise ValueError(f"{path}: primary-list lookup CFG is incomplete or mismatched")
        instructions = {str(ins.get("address", "")).lower().removeprefix("0x"): ins
                        for block in cfg.get("blocks", []) for ins in block.get("instructions", [])}
        def matches(ins: dict | None, expected: str | tuple[str, str]) -> bool:
            if not isinstance(ins, dict):
                return False
            if isinstance(expected, tuple):
                return (ins.get("mnemonic", "").lower() == expected[0]
                        and ins.get("instruction_bytes_hex", "").lower() == expected[1])
            return ins.get("text") == expected
        if len(instructions) != count or any(
                not matches(instructions.get(address), expected)
                for address, expected in anchors.items()):
            raise ValueError(f"{path}: primary-list lookup instructions changed")
        return path + "#/listing_cfg"

    sides = {}
    for side, spec in side_specs.items():
        constructor = read_json(root / spec["constructor"])
        constructor_rows = constructor.get("functions", [])
        ctor = next((item for item in constructor_rows
                     if item.get("entry", "").lower() == spec["constructor_entry"]), None)
        if (constructor.get("program") != spec["program"] or ctor is None
                or ctor.get("status") != "captured" or ctor.get("listing_truncated") is not False
                or ctor.get("listing_instruction_count") != len(ctor.get("listing", []))
                or {row.get("address", "").lower(): row.get("text") for row in ctor["listing"]}
                   .get(spec["constructor_vptr"]) != spec["constructor_vptr_text"]):
            raise ValueError(f"{side}: constructor-proven Gun vptr capture changed")
        constructor_ref = spec["constructor"] + f"#/functions/{constructor_rows.index(ctor)}/listing"

        derived_ctor = next((item for item in constructor_rows
                             if item.get("entry", "").lower() == spec["derived_constructor_entry"]), None)
        if (constructor.get("program") != spec["program"] or derived_ctor is None
                or derived_ctor.get("status") != "captured"
                or derived_ctor.get("listing_truncated") is not False
                or derived_ctor.get("listing_instruction_count") != len(derived_ctor.get("listing", []))
                or {row.get("address", "").lower(): row.get("text") for row in derived_ctor["listing"]}
                   .get(spec["derived_constructor_vptr"]) != spec["derived_constructor_vptr_text"]):
            raise ValueError(f"{side}: derived Gun constructor vptr capture changed")
        derived_constructor_ref = (spec["constructor"] +
                                   f"#/functions/{constructor_rows.index(derived_ctor)}/listing")

        vtable_refs = {}
        for role in ("slot75", "slot109"):
            vtable_path = spec[role]["file"]
            doc = read_json(root / vtable_path)
            cell = doc.get("vtable_cell", {})
            if (doc.get("schema") != "native-evidence-task-result-v1"
                    or doc.get("program") != spec["program"]
                    or doc.get("kind") != "vtable_cell" or doc.get("status") != "captured"
                    or doc.get("completeness") != "complete"
                    or cell.get("vtable_base", "").lower() != spec["vtable_base"]
                    or cell.get("cell_address", "").lower() != spec[role]["cell"]
                    or cell.get("role") != "constructor-proven Gun vtable, bounded comparison slot"
                    or cell.get("slot_offset_bytes") != (0x12C if role == "slot75" else 0x1B4)
                    or cell.get("read_length_bytes") != 4 or cell.get("bytes_read") != 4
                    or cell.get("raw_hex", "").lower() != spec[role]["raw"]
                    or cell.get("target_address", "").lower() != spec[role]["target"]
                    or cell.get("matches_expected_target") is not True):
                raise ValueError(f"{side}: captured Gun {role} cell does not match its exact target")
            vtable_refs[role] = {"capture_ref": vtable_path + "#/vtable_cell",
                                 "cell_address": "0x" + spec[role]["cell"],
                                 "raw_hex": cell["raw_hex"],
                                 "target_address": "0x" + cell["target_address"].removeprefix("0x")}

        derived_vtable_refs = {}
        for role in ("slot75", "slot109"):
            cell_spec = spec["derived_cells"][role]
            cell_doc = read_json(root / cell_spec["file"])
            cell_address = cell_spec["cell"]
            expected_offset = 0x12C if role == "slot75" else 0x1B4
            expected_address = f"{int(spec['derived_vtable_base'], 16) + expected_offset:08x}"
            if (cell_doc.get("schema") != "native-evidence-task-result-v1"
                    or cell_doc.get("program") != spec["program"]
                    or cell_doc.get("kind") != "exact_read"
                    or cell_doc.get("status") != "captured"
                    or cell_doc.get("completeness") != "complete"
                    or cell_doc.get("capture_stage") != "static_image_not_runtime_normalized"
                    or cell_doc.get("read_status") != "complete"
                    or cell_doc.get("address", "").lower().removeprefix("0x") != cell_address
                    or cell_address != expected_address
                    or cell_doc.get("read_length_bytes") != 4
                    or cell_doc.get("bytes_read") != 4
                    or cell_doc.get("raw_hex", "").lower() != cell_spec["raw"]
                    or cell_spec["raw"] != spec[role]["raw"]):
                raise ValueError(f"{side}: derived Gun {role} cell is not an exact ordinary-slot match")
            derived_vtable_refs[role] = {
                "capture_ref": cell_spec["file"],
                "vtable_base": "0x" + spec["derived_vtable_base"],
                "slot_offset_bytes": expected_offset,
                "cell_address": "0x" + cell_address,
                "read_length_bytes": 4,
                "raw_hex": cell_doc["raw_hex"],
                "same_raw_as_ordinary_slot_cell": True,
                "same_ordinary_target_address": "0x" + spec[role]["target"],
            }

        method_refs = {}
        for role, method in spec["methods"].items():
            method_refs[role] = {
                "cfg_ref": check_cfg(method["file"], spec["program"],
                                      method["entry"], method["count"], method["anchors"]),
                "checked_instruction_anchors": method["anchors"],
            }

        owner = spec["call_owner"]
        owner_ref = check_cfg(owner["file"], spec["program"], owner["entry"],
                              owner["count"], owner["anchors"])
        callee = spec["callee"]
        callee_ref = check_cfg(callee["file"], spec["program"], callee["entry"],
                               callee["count"], callee["anchors"])

        outer = spec["outer"]
        outer_doc = read_json(root / outer["file"])
        outer_inventory = outer_doc.get("primary_table_first_record_references", {})
        outer_inventory_functions = outer_inventory.get("reference_functions", {}).get("functions", [])
        outer_function = next((item for item in outer_inventory_functions
                               if item.get("entry", "").lower() == outer["entry"]), None)
        if (outer_doc.get("program") != spec["program"] or outer_function is None
                or outer_function.get("status") != "captured"
                or outer_function.get("listing_truncated") is not False
                or outer_function.get("listing_instruction_count") != len(outer_function.get("listing", []))
                or any({row.get("address", "").lower(): row.get("text")
                        for row in outer_function["listing"]}.get(address) != text
                       for address, text in outer["anchors"].items())):
            raise ValueError(f"{side}: primary cache producer Listing changed")
        outer_ref = (outer["file"] +
                     f"#/primary_table_first_record_references/reference_functions/functions/"
                     f"{outer_inventory_functions.index(outer_function)}/listing")

        sides[side] = {
            "program": spec["program"],
            "receiver_type_precondition": "runtime receiver vptr must equal either the captured ordinary Gun vtable or this specifically captured derived Gun vtable; derived equivalence is established only for slots 75 and 109, and callers do not prove either vptr for every receiver",
            "constructor_vptr_listing_ref": constructor_ref,
            "constructor_vptr_site": spec["constructor_vptr"],
            "vtable_cells": vtable_refs,
            "derived_constructor_vptr_listing_ref": derived_constructor_ref,
            "derived_constructor_vptr_site": spec["derived_constructor_vptr"],
            "derived_vtable_base": "0x" + spec["derived_vtable_base"],
            "derived_vtable_cells": derived_vtable_refs,
            "derived_slot_equivalence_scope": "exact four-byte slot75/slot109 cells match the ordinary Gun cells; no whole-derived-class or other-slot/mechanism equivalence is claimed",
            "slot75_cfg_ref": method_refs["slot75"],
            "slot109_cfg_ref": method_refs["slot109"],
            "slot75_special_token_resolution": {
                "source_special_tokens": [571, 572] if side == "source" else [],
                "host_special_tokens": [594, 595] if side == "host" else [],
                "current_token_receiver_field_offset_bytes": 0x1C,
                "captured_current_token_direct_range_inclusive": (
                    [1, 569] if side == "source" else [1, 592]),
                "current_token_outside_range_uses_slot_0x100": True,
                "alias_resolution_vtable_slot_offset_bytes": 0x100,
                "resolved_token_then_uses_slot109": True,
                "ordinary_default_path_uses_slot109": True,
                "scope_ref": method_refs["slot75"]["cfg_ref"],
            },
            "outer_primary_cache_producer_listing_ref": outer_ref,
            "outer_primary_cache_producer_scope": {
                "source": "per-primary 12-byte subvector structs under global 0x00D7C3D8; initialize a subvector then append returned object pointers from 0x005B7D50(0)",
                "host": "per-primary 12-byte subvector structs under global 0x00E59834; initialize a subvector then append returned object pointers from 0x005B2070(0)",
                "source_selector_first_dword_formula": "0x00BFA8B0 + primary_index * 0x2D8 + selector_index * 0x0C + 0x24",
                "host_selector_first_dword_formula": "0x00BF3D40 + primary_index * 0x200 + selector_index * 0x0C + 0x24",
                "slot109_equivalent_prebiased_bases": {"source": "0x00BFA8D4", "host": "0x00BF3D64"},
                "field_offset_0x24_added_once": True,
                "source_primary_stride_bytes": 0x2D8,
                "host_primary_stride_bytes": 0x200,
                "inner_slot_stride_bytes": 0x0C,
                "field_offset_bytes": 0x24,
                "producer_listing_anchors": outer["anchors"],
            },
            "row_pointer_call_owner_cfg_ref": owner_ref,
            "ammo_row_call_cfg_ref": callee_ref,
            "caller_receiver_scope": "the outer method's incoming ECX is saved in EBX and passed as the first stack argument; this ties the nested receiver to that object, not to Ammo*",
            "nested_receiver_argument_site": ("0x005C5325" if side == "source" else "0x005BEFA5"),
            "ammo_row_token_pass_site": ("0x005C5328" if side == "source" else "0x005BEFA8"),
            "nested_slot75_call_site": ("0x005C532C" if side == "source" else "0x005BEFAC"),
            "slot109_effect": "match token against the first DWORD of each 12-byte selector entry for this primary index; zero terminates; maximum 24 entries; return ordinal or -1",
            "slot75_result_effect": "negative -1 is clamped to ordinal 0 before indexing the same primary's cached subvector",
            "unresolved_indirect_branches_remain": True,
        }

    xref_path = ".tmp/toolchain-batch231-ammo-identity-consumers/host-005b6440-existing-xrefs.json"
    xref_doc = read_json(root / xref_path)
    expected_xrefs = {
        ("0x6bea91", "0x6be260"), ("0x6bebfd", "0x6be260"),
        ("0x78bce1", "0x78b1d0"),
    }
    actual_xrefs = {(item.get("from", "").lower(), item.get("function_entry", "").lower())
                    for item in xref_doc.get("references", [])}
    if (xref_doc.get("schema") != "native-evidence-task-result-v1"
            or xref_doc.get("program") != "CM Shock Force 2.exe"
            or xref_doc.get("kind") != "existing_xrefs"
            or xref_doc.get("target_address", "").lower() != "0x005b6440"
            or xref_doc.get("reference_count_captured") != 3
            or xref_doc.get("references_truncated") is not False
            or actual_xrefs != expected_xrefs):
        raise ValueError("host Ammo row-pointer caller xrefs changed")
    host_caller_cfgs = {}
    for entry, path, count, sites in (
            ("006be260", ".tmp/toolchain-batch231-ammo-identity-consumers/host-006be260.json", 1089,
             {"006bea4a": ("mov", "8b8788030000"),
              "006bea50": ("mov", "8b8f38050000"),
              "006bea56": ("mov", "894508"), "006bea59": ("mov", "894d18"),
              "006bea5c": ("jnz", "7576"), "006bea7d": ("call", "ffd0"),
              "006bea84": ("mov", "8b4d18"), "006bea8e": ("push", "ff7508"),
              "006bea91": ("call", "e8aa79efff"),
              "006bebb6": ("mov", "8b8788030000"),
              "006bebbc": ("mov", "8b8f3c050000"),
              "006bebc2": ("mov", "894510"), "006bebc5": ("mov", "894d08"),
              "006bebc8": ("jnz", "7576"), "006bebe9": ("call", "ffd0"),
              "006bebf0": ("mov", "8b4d08"), "006bebfa": ("push", "ff7510"),
              "006bebfd": ("call", "e83e78efff")}),
            ("0078b1d0", ".tmp/toolchain-batch231-ammo-identity-consumers/host-0078b1d0.json", 843,
             {"0078bcd9": ("mov", "8b0e"), "0078bce1": ("call", "e85aa7e2ff")})):
        doc = read_json(root / path)
        cfg = doc.get("listing_cfg", {})
        if (doc.get("schema") != "native-evidence-task-result-v1"
                or doc.get("program") != "CM Shock Force 2.exe"
                or doc.get("kind") != "listing_cfg" or doc.get("status") != "captured"
                or cfg.get("entry_address", "").lower().removeprefix("0x") != entry
                or cfg.get("instructions_captured") != count
                or cfg.get("traversal_truncated") is not False
                or cfg.get("global_stop_reason") != "worklist_exhausted"
                or cfg.get("pending_work") != []):
            raise ValueError(f"{path}: caller CFG is incomplete or mismatched")
        instructions = {str(ins.get("address", "")).lower().removeprefix("0x"): ins
                        for block in cfg.get("blocks", []) for ins in block.get("instructions", [])}
        if any(instructions.get(address, {}).get("mnemonic", "").lower() != mnemonic
               or instructions.get(address, {}).get("instruction_bytes_hex", "").lower() != raw_hex
               for address, (mnemonic, raw_hex) in sites.items()):
            raise ValueError(f"{path}: exact receiver setup/callsite changed")
        host_caller_cfgs[entry] = {"capture_ref": path + "#/listing_cfg",
                                   "instruction_count": count,
                                   "call_and_receiver_setup_sites": sorted(sites)}

    host_caller_cfgs["006be260"]["reused_frame_slot_receiver_observations"] = {
        "status": "CAPTURED_LOCAL_FRAME_SLOT_OVERWRITES",
        "positive_frame_slots_are_not_immutable_entry_arguments": True,
        "paths": [
            {"call_site": "0x006BEA91", "parent_register": "EDI",
             "receiver_parent_field_offset_bytes": 0x538,
             "receiver_load_site": "0x006BEA50",
             "receiver_frame_slot": "[EBP+0x18]",
             "frame_slot_store_site": "0x006BEA59", "receiver_reload_site": "0x006BEA84",
             "other_stack_argument_parent_field_offset_bytes": 0x388,
             "other_argument_load_site": "0x006BEA4A",
             "other_argument_frame_slot": "[EBP+0x08]",
             "other_argument_store_site": "0x006BEA56", "other_argument_push_site": "0x006BEA8E",
             "branch_condition": "fallthrough of JNZ at 0x006BEA5C",
             "intervening_unresolved_indirect_call_site": "0x006BEA7D"},
            {"call_site": "0x006BEBFD", "parent_register": "EDI",
             "receiver_parent_field_offset_bytes": 0x53C,
             "receiver_load_site": "0x006BEBBC",
             "receiver_frame_slot": "[EBP+0x08]",
             "frame_slot_store_site": "0x006BEBC5", "receiver_reload_site": "0x006BEBF0",
             "other_stack_argument_parent_field_offset_bytes": 0x388,
             "other_argument_load_site": "0x006BEBB6",
             "other_argument_frame_slot": "[EBP+0x10]",
             "other_argument_store_site": "0x006BEBC2", "other_argument_push_site": "0x006BEBFA",
             "branch_condition": "fallthrough of JNZ at 0x006BEBC8",
             "intervening_unresolved_indirect_call_site": "0x006BEBE9"},
        ],
        "scope_limit": "Listed local load/store/reload paths only; intervening indirect callees and arbitrary alias writes are not resolved. Caller entry-argument values must not be substituted for the reused slots at these sites.",
        "parent_dynamic_type_proven": False,
        "receiver_gun_vptr_proven": False,
        "field_projection_or_identity_assignment_authorized": False,
    }

    return {
        "status": "CAPTURED_CONDITIONAL_GUN_PRIMARY_LIST_TOKEN_LOOKUP",
        "scope": "row +0 token relation to the selector entry and cached object ordinal only when the nested receiver has the captured ordinary Gun vptr or the specifically captured derived Gun vptr whose exact slot75/slot109 cells match",
        "source_host_sides": sides,
        "host_direct_caller_xrefs_ref": xref_path + "#/references",
        "host_direct_caller_cfgs": host_caller_cfgs,
        "host_caller_capture_scope_note": "three existing IDB xrefs are captured; they are not proof of all program callers",
        "source_outer_caller_scope_note": "source outer receiver's caller identity/vptr is not established by this evidence",
        "identity_limits": {
            "ammo_header_token_and_persistent_key_are_distinct_fields": True,
            "numeric_inequality_between_header_token_and_persistent_key_established": False,
            "ammo_header_token_is_not_assigned_as_target_ammo_id": True,
            "target_ammo_identity_assigned": False,
            "no_target_ordinal_or_slot_assigned": True,
            "no_target_field_bytes_projected": True,
            "runtime_ready": False,
        },
    }


def export(root: Path, namespace_path: Path, all_active: bool,
           namespace: dict | None = None) -> dict:
    equipment = root / "db/derived/equipment"
    bindings = read_json(equipment / "primary_ammo_slot_bindings.json")
    if bindings.get("schema") != "aio.primary-ammo-slot-bindings.v1":
        raise ValueError("expected current primary Ammo slot bindings")
    source, source_rows = load_rows(equipment / "cmbs_ammo_ghidra.json")
    host, host_rows = load_rows(equipment / "cmsf2_ammo_ghidra.json")
    if (source.get("title") != "CMBS" or host.get("title") != "CMSF2"
            or len(source_rows) != 570 or len(host_rows) != 593):
        raise ValueError("expected complete captured source and host Ammo catalogs")
    codec = read_json(equipment / "weapon_stream_codec.json")
    if codec.get("schema") != "aio.weapon-stream-interface-codec.v1":
        raise ValueError("expected captured Ammo key reader/writer evidence")
    for role, rows in (("source", source_rows), ("target", host_rows)):
        catalog = codec[role]["content_key_catalog"]["ammo"]["rows"]
        if (len(catalog) != len(rows) or any(
                item.get("native_index") != ident
                or item.get("persistent_key_u32") != u32(rows[ident][2], 0x10)
                for ident, item in enumerate(catalog))):
            raise ValueError(f"{role}: stream key catalog disagrees with captured Ammo rows")
    if namespace is None:
        namespace = read_json(namespace_path)
    if (namespace.get("schema") != "aio.cmbs.name-namespace.v1"
            or namespace.get("source_title") != "CMBS" or namespace.get("target_title") != "CMSF2"
            or type(namespace.get("original_host_prefix_bytes_preserved")) is not int
            or namespace["original_host_prefix_bytes_preserved"] <= 0):
        raise ValueError("expected the prepared append-only CMBS Name namespace")
    names = read_json(root / "db/dictionaries/cmbs_names.json")
    name_entries = {}
    for pos, entry in enumerate(namespace["entries"]):
        index = entry["source_index"]
        if index in name_entries:
            raise ValueError("duplicate source Name namespace entry")
        name_entries[index] = (pos, entry)

    # Reuse the existing native evidence validators rather than promoting a
    # previous binding's conclusions to a new parent by matching a numeric ID.
    rule = consumer_rule(root / ".tmp/toolchain-batch6-primary-http",
                         root / ".tmp/toolchain-batch11-primary-ammo",
                         root / ".tmp/toolchain-batch11-ballistic-operands", root)
    model = _model_counter_consumer_evidence(
        root, root / ".tmp/toolchain-batch11-ballistic-operands/results",
        root / ".tmp/toolchain-batch83-ammo-model-loader-evidence/results")
    constructors = model["model_projection"]["constructor_and_loader"]
    zero_model_paths = {
        "source": _zero_model_constructor_evidence(root, "source", rule["source"], constructors["source"]),
        "target": _zero_model_constructor_evidence(root, "target", rule["target"], constructors["host"]),
    }
    name_evidence = _name_normalization_evidence(
        root, root / ".tmp/toolchain-batch72-ammo-name-row-contexts/results",
        root / ".tmp/toolchain-batch12-equipment-labels/results")
    ammo_plus28_evidence = _ammo_plus28_pow_input_evidence(root)
    ammo_plus18_evidence = _ammo_plus18_local_formula_evidence(root)
    ammo_plus68_evidence = _ammo_plus68_startup_cache_evidence(root)
    ammo_zero_linked_factory_evidence = _ammo_zero_linked_factory_input_evidence(root)
    ammo_replacement_fields_evidence = _ammo_replacement_table_fields_evidence(root)
    ammo_plus3c_gate_evidence = _ammo_plus3c_integer_gate_evidence(root)
    ammo_plus50_gate_evidence = _ammo_plus50_byte_clamp_gate_evidence(root)
    ammo_plus34_case2_evidence = _ammo_plus34_gun_slot_case2_evidence(root)
    ammo_plus0_primary_list_lookup_evidence = _ammo_plus0_primary_list_lookup_evidence(root)
    descriptor_plan = read_json(equipment / "ammo_physical_descriptor_plans.json")
    ammo_plus2c_evidence, source_descriptor_discriminators = _ammo_plus2c_conditional_evidence(
        root, descriptor_plan)
    selected = {row["source_id"] for row in bindings["unmapped_ammo_ids"]}
    if all_active:
        selected.update(row["source_id"] for row in bindings["ammo_bindings"])
    primary_uses = {}
    for row_pos, primary in enumerate(bindings["primary_field_projections"]):
        for slot_pos, slot in enumerate(primary["slots"]):
            if slot.get("reached_before_zero_terminator") and slot["source_ammo_id"]:
                primary_uses.setdefault(slot["source_ammo_id"], []).append({
                    "source_primary_index": primary["source_primary_index"],
                    "source_primary_reader_key": primary["source_reader_key_u32"],
                    "slot_index": slot["slot_index"],
                    "slot_ref": "data/native_primary_ammo_slot_bindings.json"
                                f"#/primary_field_projections/{row_pos}/slots/{slot_pos}"})
    host_class_witnesses = {}
    host_key_indices = {}
    for ident, (_, _, raw) in host_rows.items():
        host_class_witnesses.setdefault(u32(raw, 0x38), ident)
        host_key_indices.setdefault(u32(raw, 0x10), []).append(ident)

    output = []
    for source_id in sorted(selected):
        pos, captured, raw = source_rows[source_id]
        fragments, unresolved = [], []

        def field(offset: int, target: int, scope: str, evidence: dict) -> None:
            fragments.append({"offset_bytes": offset, "width_bytes": 4,
                              "source_value_u32": u32(raw, offset),
                              "prepared_value_u32": target,
                              "prepared_raw_hex": struct.pack("<I", target).hex(),
                              "scope": scope, "evidence": evidence})

        name_index = u32(raw, 4)
        if name_index and u32(raw, 8) == 0:
            entry_pos, entry = name_entries[name_index]
            prepared_index = entry.get("prepared_host_index")
            if (type(prepared_index) is not int or prepared_index <= 0
                    or names[name_index].get("source_index") != name_index
                    or names[name_index].get("text") != entry.get("source_text")):
                raise ValueError(f"Ammo {source_id}: Name namespace/dictionary mismatch")
            field(4, prepared_index, "prepared Name resource only; native registration unproved",
                  {"namespace_ref": f"mappings/name_namespace.json#/entries/{entry_pos}",
                   "source_dictionary_ref": f"db/dictionaries/cmbs_names.json#/{name_index}",
                   "native_formatter_evidence_ref": "db/derived/equipment/primary_ammo_slot_bindings.json#/dependency_evidence/name_index_normalization_evidence"})
        else:
            unresolved.append({"offset_bytes": 4, "reason": "zero Name sentinel or nonzero direct label pointer; no target Name fragment emitted"})

        plus28_bits = u32(raw, 0x28)
        plus28_float = struct.unpack_from("<f", raw, 0x28)[0]
        if math.isfinite(plus28_float):
            field(0x28, plus28_bits,
                  "finite source Ammo +0x28 float32 raw bits retained; captured pow-input field only",
                  {"native_evidence_ref": "#/native_ammo_plus28_preservation_evidence",
                   "source_float32_value": plus28_float,
                   "raw_bits_preserved_without_host_candidate_normalization": True})
        else:
            unresolved.append({"offset_bytes": 0x28,
                               "reason": "source Ammo +0x28 is non-finite; finite-float projection rule does not apply"})

        plus1c_bits = u32(raw, 0x1c)
        plus1c_float = struct.unpack_from("<f", raw, 0x1c)[0]
        if math.isfinite(plus1c_float):
            field(0x1c, plus1c_bits,
                  "finite source Ammo +0x1C float32 raw bits retained; captured +0x68 initializer input only",
                  {"native_evidence_ref": "#/native_ammo_plus68_startup_cache_evidence",
                   "source_float32_value": plus1c_float,
                   "raw_bits_preserved_without_host_candidate_normalization": True,
                   "initializer_input_scope": "the captured nonzero-row loop reads Ammo +0x1C before the kind-0xB branch; only kind 0xB adds 100 before the common +0x68 calculation",
                   "other_plus1c_consumers_proved": False,
                   "plus68_cache_target_preconditions": {
                       "target_plus1c_bits_must_equal_source": True,
                       "target_plus28_bits_must_equal_source": True,
                       "target_plus30_raw_dword_must_equal_source": True,
                       "target_kind11_branch_must_equal_source": True,
                       "target_kind_value_is_not_emitted_or_rewritten": True,
                       "derived_plus68_value_requires_same_rounding_and_runtime_float_state": True,
                       "target_index_assigned": False,
                       "explicit_plus68_cache_replay_required": True,
                   },
                   "scope_excludes": ["other Ammo +0x1C consumers", "complete Ammo row or target identity"]})
        else:
            unresolved.append({"offset_bytes": 0x1c,
                               "reason": "source Ammo +0x1C is non-finite; finite +0x68 initializer-input projection rule does not apply"})

        plus30_raw = u32(raw, 0x30)
        field(0x30, plus30_raw,
              "source Ammo +0x30 raw DWORD retained as the captured paired ballistic dispatch input only",
              {"native_evidence_ref": "#/native_ammo_zero_linked_factory_input_evidence",
               "source_raw_hex": raw[0x30:0x34].hex(),
               "source_stage": "static captured row",
               "target_preconditions": {
                   "target_same_plus30_raw_dword": True,
                   "same_consumer_context_required": True,
                   "target_ammo_identity_assigned": False,
                   "target_row_and_descriptor_dependencies_resolved": False,
               },
               "dispatch_role": "paired factory loads this DWORD into ECX; ballistic entry copies ECX to ESI and compares it with 0xB",
               "global_enum_name_or_identity_assigned": False,
               "observed_source_value_range_is_capacity": False,
               "scope_excludes": ["other consumers and global enum semantics", "complete Ammo row or target identity"]})

        plus3c_bits = u32(raw, 0x3c)
        plus3c_float = struct.unpack_from("<f", raw, 0x3c)[0]
        if math.isfinite(plus3c_float):
            source_unmapped_binding = next((item for item in bindings.get("unmapped_ammo_ids", [])
                                            if item.get("source_id") == source_id), None)
            host_field_witnesses = []
            for candidate_id in (source_unmapped_binding or {}).get("exact_payload_candidates", []):
                if candidate_id not in host_rows:
                    raise ValueError(f"Ammo {source_id}: exact payload candidate {candidate_id} is absent from host table")
                host_raw = host_rows[candidate_id][2]
                host_field_witnesses.append({
                    "candidate_host_ammo_id": candidate_id,
                    "candidate_relation": "existing exact payload candidate; not a target identity assignment",
                    "host_plus3c_raw_hex": host_raw[0x3c:0x40].hex(),
                    "same_plus3c_raw_bits": host_raw[0x3c:0x40] == raw[0x3c:0x40],
                    "host_capture_ref": f"db/derived/equipment/cmsf2_ammo_ghidra.json#/rows/{host_rows[candidate_id][0]}",
                })
            field(0x3c, plus3c_bits,
                  "source Ammo +0x3C float32 raw bits retained for the paired signed integer gate only",
                  {"native_evidence_ref": "#/native_ammo_plus3c_integer_gate_evidence",
                   "source_capture_ref": f"db/derived/equipment/cmbs_ammo_ghidra.json#/rows/{pos}",
                   "source_float32_value": plus3c_float,
                   "source_raw_float32_bits_preserved": True,
                   "consumer_cvttss2si_integer_result_written_back": False,
                   "consumer_branch": "CVTTSS2SI to signed ESI; TEST ESI,ESI; JLE takes the nonpositive branch",
                   "target_preconditions": {
                       "target_plus3c_raw_float32_bits_must_equal_source": True,
                       "target_ammo_index_assigned": False,
                       "target_identity_assigned_from_zero_or_field_equality": False,
                   },
                   "existing_payload_candidate_field_witnesses": host_field_witnesses,
                   "field_witnesses_do_not_assign_host_ammo_identity": True,
                   "scope_excludes": ["other Ammo +0x3C consumers", "CVTTSS2SI result serialization",
                                      "complete Ammo row or target identity"]})
        else:
            unresolved.append({"offset_bytes": 0x3c,
                               "reason": "source Ammo +0x3C is non-finite; finite raw-float gate projection does not apply",
                               "source_raw_hex": raw[0x3c:0x40].hex(),
                               "native_evidence_ref": "#/native_ammo_plus3c_integer_gate_evidence"})

        plus50_binding = next((item for item in bindings.get("unmapped_ammo_ids", [])
                               if item.get("source_id") == source_id), None)
        plus50_witnesses = []
        for candidate_id in (plus50_binding or {}).get("exact_payload_candidates", []):
            if candidate_id not in host_rows:
                raise ValueError(f"Ammo {source_id}: exact payload candidate {candidate_id} is absent from host table")
            host_raw = host_rows[candidate_id][2]
            plus50_witnesses.append({
                "candidate_host_ammo_id": candidate_id,
                "candidate_relation": "existing exact payload candidate; not a target identity assignment",
                "host_plus50_raw_hex": host_raw[0x50:0x51].hex(),
                "same_plus50_raw_byte": host_raw[0x50:0x51] == raw[0x50:0x51],
                "host_capture_ref": f"db/derived/equipment/cmsf2_ammo_ghidra.json#/rows/{host_rows[candidate_id][0]}",
            })
        fragments.append({"offset_bytes": 0x50, "width_bytes": 1,
                          "source_value_u8": raw[0x50], "prepared_value_u8": raw[0x50],
                          "prepared_raw_hex": raw[0x50:0x51].hex(),
                          "scope": "source Ammo +0x50 raw byte retained for the paired clamp gate only",
                          "evidence": {
                              "native_evidence_ref": "#/native_ammo_plus50_byte_clamp_gate_evidence",
                              "source_capture_ref": f"db/derived/equipment/cmbs_ammo_ghidra.json#/rows/{pos}",
                              "source_raw_byte_preserved": True,
                              "consumer_effect": "zero takes JZ around the min-2 clamp; nonzero reaches the clamp",
                              "following_three_bytes_projected": False,
                              "target_ammo_index_assigned": False,
                              "target_identity_assigned_from_byte_equality": False,
                              "existing_payload_candidate_field_witnesses": plus50_witnesses,
                              "field_witnesses_do_not_assign_host_ammo_identity": True,
                              "scope_excludes": ["adjacent +0x51..+0x53 bytes", "other consumers",
                                                 "complete Ammo row or target identity"],
                          }})

        source_binding = next((item for item in bindings.get("ammo_bindings", [])
                               if item.get("source_id") == source_id), None)
        if source_binding and type(source_binding.get("target_id")) is int:
            plus34_host_ids = [source_binding["target_id"]]
            plus34_relation = "existing Ammo binding target; this fragment does not assign identity"
        else:
            source_unmapped = next((item for item in bindings.get("unmapped_ammo_ids", [])
                                    if item.get("source_id") == source_id), None)
            plus34_host_ids = (source_unmapped or {}).get("exact_payload_candidates", [])
            plus34_relation = "existing exact payload candidate; not a target identity assignment"
        plus34_witnesses = []
        for candidate_id in plus34_host_ids:
            if candidate_id not in host_rows:
                raise ValueError(f"Ammo {source_id}: +0x34 host witness {candidate_id} is absent from host table")
            host_raw = host_rows[candidate_id][2]
            plus34_witnesses.append({
                "candidate_host_ammo_id": candidate_id,
                "candidate_relation": plus34_relation,
                "host_plus34_raw_hex": host_raw[0x34:0x38].hex(),
                "same_plus34_raw_dword": host_raw[0x34:0x38] == raw[0x34:0x38],
                "host_capture_ref": f"db/derived/equipment/cmsf2_ammo_ghidra.json#/rows/{host_rows[candidate_id][0]}",
            })
        field(0x34, u32(raw, 0x34),
              "source Ammo +0x34 raw DWORD retained only for the paired Gun slot-0x98 comparison predicate",
              {"native_evidence_ref": "#/native_ammo_plus34_gun_slot_case2_evidence",
               "source_capture_ref": f"db/derived/equipment/cmbs_ammo_ghidra.json#/rows/{pos}",
               "source_raw_dword_preserved": True,
               "consumer_branch_condition": "+0x34 DWORD == 2 selects the captured true edge; all other raw values select its fallthrough edge",
               "target_precondition": {"target_plus34_raw_dword_must_equal_source_for_same_branch": True,
                                       "target_ammo_index_assigned": False,
                                       "target_identity_assigned_from_value_or_equality": False},
               "existing_host_field_witnesses": plus34_witnesses,
               "field_witnesses_do_not_assign_host_ammo_identity": True,
               "enum_domain_or_value_mapping_established": False,
               "initialization_semantics_established": False,
               "scope_excludes": ["other consumers or global enum semantics", "Ammo initialization semantics",
                                  "complete Ammo row or target identity"]})

        for offset, label, role in (
                (0x40, "plus40_float_input", "captured ballistic stackword-0 float input"),
                (0x44, "plus44_float_input", "captured ballistic float stack input"),
                (0x48, "plus48_counter_input", "captured entry-EDX zero/nonzero counter-path input"),
                (0x4c, "plus4c_count_threshold_input", "captured ballistic count/threshold DWORD input")):
            value = u32(raw, offset)
            if value == 0:
                field(offset, 0,
                      f"source static Ammo +0x{offset:02X} zero retained for {role} only",
                      {"native_evidence_ref": "#/native_ammo_zero_linked_factory_input_evidence",
                       "source_raw_hex": raw[offset:offset + 4].hex(),
                       "source_stage": "static captured row",
                       "source_value_is_zero": True,
                       "target_preconditions": {
                           "target_same_field_zero": True,
                           "same_consumer_context_required": True,
                           "target_ammo_identity_assigned": False,
                           "target_row_and_descriptor_dependencies_resolved": False,
                       },
                       "consumer_role": role,
                       "scope_excludes": ["other consumers of this field", "complete Ammo row or target identity"]})
            else:
                unresolved.append({"offset_bytes": offset,
                                   "reason": f"source Ammo +0x{offset:02X} is nonzero; zero-input-only linked factory projection does not apply"})

        replacement_ammo_id = u32(raw, 0x64)
        if replacement_ammo_id == 0:
            field(0x64, 0,
                  "source Ammo +0x64 zero replacement-ID sentinel; paired replacement consumer exits before +0x60/+0x5C",
                  {"native_evidence_ref": "#/native_ammo_replacement_table_fields_evidence",
                   "source_raw_hex": raw[0x64:0x68].hex(),
                   "source_value_is_zero": True,
                   "replacement_id_domain": "CMBS Ammo table row ID",
                   "source_replacement_identity_assigned": False,
                   "target_preconditions": {
                       "target_plus64_zero_sentinel_required": True,
                       "target_ammo_identity_assigned": False,
                       "target_row_and_descriptor_dependencies_resolved": False,
                   },
                   "consumer_scope": "paired replacement consumer's signed +0x64 <= 0 early exit only",
                   "early_exit_proves_plus60_plus5c_unread": True,
                   "scope_excludes": ["nonzero source replacement IDs", "+0x60/+0x5C thresholds",
                                      "other +0x64 consumers", "complete Ammo row or target identity"]})
        else:
            unresolved.append({"offset_bytes": 0x64,
                               "reason": "nonzero replacement value is a CMBS Ammo row identity; no CMSF2 Ammo identity mapping",
                               "source_replacement_ammo_id": replacement_ammo_id,
                               "source_identity_domain": "CMBS Ammo table row ID",
                               "target_ammo_id": None,
                               "native_evidence_ref": "#/native_ammo_replacement_table_fields_evidence"})

        plus18_bits = u32(raw, 0x18)
        plus18_float = struct.unpack_from("<f", raw, 0x18)[0]
        if math.isfinite(plus18_float):
            field(0x18, plus18_bits,
                  "finite source Ammo +0x18 float32 raw bits retained; captured local threshold/formula-input projection only",
                  {"native_evidence_ref": "#/native_ammo_plus18_local_formula_evidence",
                   "source_float32_value": plus18_float,
                   "raw_bits_preserved_without_host_candidate_normalization": True,
                   "target_preconditions": {
                       "target_plus18_bits_must_equal_source": True,
                       "target_descriptor_plus8_equals_11_predicate_must_equal_source": True,
                       "target_descriptor_plus4_equals_1_predicate_must_equal_source": True,
                       "formula_path_requires_no_early_return_and_descriptor_plus4_not_1": True,
                       "same_incoming_xmm1_context_required": True,
                       "same_xmm_scale_input_required": True,
                       "target_descriptor_index_assigned": False,
                       "target_guards_satisfied": None,
                   },
                   "scope_excludes": ["other branches and the other Ammo +0x18 helper consumers",
                                      "the unresolved downstream helper callees",
                                      "complete Ammo row or target identity"]})
        else:
            unresolved.append({"offset_bytes": 0x18,
                               "reason": "source Ammo +0x18 is non-finite; finite local threshold/formula projection rule does not apply"})

        if source_id == 0:
            unresolved.append({"offset_bytes": 0x68,
                               "reason": "native +0x68 initializer loop skips row zero"})
        else:
            try:
                derived = normalize_ammo_rows({source_id: raw}, "CMBS")["rows"][0]
                normalized_raw = bytes.fromhex(derived["normalized_hex"])
                if (len(normalized_raw) != 108
                        or normalized_raw[:0x68] != raw[:0x68]
                        or normalized_raw[0x6c:] != raw[0x6c:]):
                    raise ValueError("existing normalizer changed bytes outside the +0x68 field")
                cache_bits = struct.unpack_from("<I", normalized_raw, 0x68)[0]
                source_kind = u32(raw, 0x30)
                field(0x68, cache_bits,
                      "conditional inlined Ammo +0x68 cache initializer fragment; no whole-row conversion",
                      {"native_evidence_ref": "#/native_ammo_plus68_startup_cache_evidence",
                       "source_capture_ref": f"db/derived/equipment/cmbs_ammo_ghidra.json#/rows/{pos}",
                       "source_static_plus68_raw_hex": raw[0x68:0x6c].hex(),
                       "prepared_plus68_raw_hex": normalized_raw[0x68:0x6c].hex(),
                       "derived_with": "tools/export_ammo_records.py::normalize_ammo_rows",
                       "source_plus1c_raw_hex": raw[0x1c:0x20].hex(),
                       "source_plus28_raw_hex": raw[0x28:0x2c].hex(),
                       "source_plus30_u32": source_kind,
                       "source_kind11_branch_taken": source_kind == 11,
                       "target_preconditions": {
                           "target_plus1c_bits_must_equal_source": True,
                           "target_plus28_bits_must_equal_source": True,
                           "target_kind11_branch_must_equal_source": True,
                           "target_guard_satisfied": None,
                           "target_ammo_index_assigned": False,
                           "host_captured_initializer_index_domain": {"minimum_inclusive": 1,
                                                                        "maximum_inclusive": 592},
                           "target_index_above_592_is_not_automatically_initialized": True,
                           "explicit_write_of_only_target_plus68_required": True,
                       },
                       "rounding_precondition": "same round-to-nearest behavior as normalizer",
                       "runtime_mxcsr_rounding_control": "unknown",
                       "runtime_ftz_daz_state": "unknown",
                       "other_startup_effects_proved": False})
            except (ValueError, OverflowError, struct.error) as error:
                unresolved.append({"offset_bytes": 0x68,
                                   "reason": f"unsupported +0x68 cache inputs or normalizer result: {error}"})

        source_descriptor_index = u32(raw, 0x14)
        source_discriminator = source_descriptor_discriminators.get(source_descriptor_index)
        if source_discriminator is None:
            unresolved.append({"offset_bytes": 0x2c,
                               "reason": "source Ammo +0x14 does not select a descriptor row in the captured physical slice; no +0x2C fragment emitted"})
        elif source_discriminator == 0x11:
            unresolved.append({"offset_bytes": 0x2c,
                               "reason": "source physical descriptor +0x08 is 0x11; native branch reads Ammo +0x4C and child Ammo +0x2C instead"})
        else:
            plus2c_bits = u32(raw, 0x2c)
            plus2c_float = struct.unpack_from("<f", raw, 0x2c)[0]
            if not math.isfinite(plus2c_float):
                unresolved.append({"offset_bytes": 0x2c,
                                   "reason": "source Ammo +0x2C is non-finite; finite-float projection rule does not apply"})
            else:
                field(0x2c, plus2c_bits,
                      "conditional source Ammo +0x2C float32 raw bits retained for direct descriptor branch only",
                      {"native_evidence_ref": "#/native_ammo_plus2c_conditional_preservation_evidence",
                       "source_descriptor_index": source_descriptor_index,
                       "source_physical_descriptor_discriminator_u32": source_discriminator,
                       "source_float32_value": plus2c_float,
                       "raw_bits_preserved_without_host_candidate_normalization": True,
                       "required_target_descriptor_discriminator_u32": source_discriminator,
                       "source_physical_descriptor_discriminator_address": f"0x{0x00AF1890 + source_descriptor_index * 0x4C + 8:08X}",
                       "target_descriptor_guard_satisfied": None,
                       "target_descriptor_guard_status": "UNVERIFIED_TARGET_UNASSIGNED",
                       "target_ammo_index_assigned": False,
                       "target_descriptor_index_assigned": False,
                       "descriptor_dependency_resolved": False})

        descriptor_id = u32(raw, 0x14)
        try:
            descriptor = _descriptor_binding_with_primary_effect_scope(
                root, descriptor_id, rule["effect_consumer_projection"])
            field(0x14, descriptor["target_descriptor_id"],
                  "primary ballistic-cache descriptor/effect projection only", descriptor)
        except ValueError as error:
            unresolved.append({"offset_bytes": 0x14, "reason": str(error)})

        class_id = u32(raw, 0x38)
        witness_id = host_class_witnesses.get(class_id)
        if witness_id is not None:
            try:
                class_projection = _class_secondary_primary_pair(
                    root, source_id, witness_id, raw, host_rows[witness_id][2], rule)
                class_evidence = {"host_class_witness_ammo_id": witness_id,
                                  "witness_is_not_target_ammo_identity": True,
                                  "projection": class_projection}
                class_scope = "primary initializer simple-branch class/secondary projection only"
                if (class_projection.get("source_class38_index") == 21
                        and class_projection.get("target_class38_index") == 21
                        and class_projection.get("source_secondary_index") == 10
                        and class_projection.get("target_secondary_index") == 10):
                    try:
                        class_evidence["additional_consumer_evidence"] = (
                            _ammo_plus38_getter_consumer_evidence(root, source_id, class_projection))
                        class_scope = ("primary initializer simple branch plus paired getter consumer "
                                       "for captured class index 21 / secondary index 10 only")
                    except ValueError as error:
                        class_evidence["additional_consumer_evidence"] = {
                            "status": "UNRESOLVED_ADDITIONAL_CONSUMER_CAPTURE",
                            "reason": str(error),
                            "base_initializer_projection_retained": True,
                        }
                field(0x38, class_projection["target_class38_index"],
                      class_scope, class_evidence)
            except ValueError as error:
                unresolved.append({"offset_bytes": 0x38, "reason": str(error)})
        else:
            unresolved.append({"offset_bytes": 0x38, "reason": "no captured host class witness"})

        source_selector, source_category = u32(raw, 0x54), u32(raw, 0x58)
        category = model["counter_projection"]["supported_category_pairs"].get(str(source_category))
        if category is not None:
            field(0x58, category["host_category"], "captured counter category field/vector consumer only", category)
        else:
            unresolved.append({"offset_bytes": 0x58, "reason": "counter category has no validated projection"})

        candidates = []
        if source_selector == 0:
            source_domain = zero_model_paths["source"]["input_ammo_id_domain"]
            if source_domain["minimum_inclusive"] <= source_id <= source_domain["maximum_inclusive"]:
                field(0x54, 0,
                      "model constructor zero-selector returns no model; input-row-domain conditional only",
                      {"source_model_selector": 0,
                       "source_model_selector_ref": "db/derived/equipment/cmbs_ammo_model_selectors.json#/source/zero_selector",
                       "target_model_selector": 0,
                       "target_model_selector_ref": "db/derived/equipment/cmbs_ammo_model_selectors.json#/host/zero_selector",
                       "source_constructor_zero_path": zero_model_paths["source"],
                       "target_constructor_zero_path": zero_model_paths["target"],
                       "source_ammo_row_id_within_constructor_domain": source_id,
                       "target_ammo_row_id_condition": {
                           "minimum_inclusive": zero_model_paths["target"]["input_ammo_id_domain"]["minimum_inclusive"],
                           "maximum_inclusive": zero_model_paths["target"]["input_ammo_id_domain"]["maximum_inclusive"],
                           "target_row_id_assigned": False,
                       },
                       "scope": "zero model selector only; no Ammo row identity, allocation, registration, or complete-row conversion"})
            else:
                unresolved.append({"offset_bytes": 0x54,
                                   "reason": "source Ammo row ID is outside the captured model-constructor input domain"})
        elif category is not None:
            for target_selector in sorted(int(key) for key in model["model_projection"]["host"]):
                # A scratch input to the existing projection validator. It is
                # never an emitted Ammo record or a host-parent candidate.
                scratch = bytearray(raw)
                struct.pack_into("<I", scratch, 0x54, target_selector)
                struct.pack_into("<I", scratch, 0x58, category["host_category"])
                try:
                    candidates.append(_model_counter_pair(raw, bytes(scratch), model))
                except ValueError:
                    continue
        candidate_groups = {}
        for candidate in candidates:
            decision = candidate["counter_mapping_decision"]
            signature = (
                candidate["model_kind_u32"], candidate["model_token_bytes_hex"],
                candidate["source_counter_category"], candidate["target_counter_category"],
                decision.get("status"), decision.get("source_category"),
                decision.get("host_category"), tuple(decision.get("exact_host_candidates", [])),
            )
            candidate_groups.setdefault(signature, []).append(candidate)

        if len(candidates) == 1:
            field(0x54, candidates[0]["target_model_selector"],
                  "captured kind-0/token model constructor and loader projection only", candidates[0])
        elif candidates and len(candidate_groups) == 1:
            equivalent = next(iter(candidate_groups.values()))
            equivalent.sort(key=lambda item: item["target_model_selector"])
            chosen = equivalent[0]
            source_view = model["model_projection"]["source"][str(source_selector)]
            target_views = model["model_projection"]["host"]
            source_tail = bytes.fromhex(source_view["raw_hex"])[0x24:0x28].hex()
            candidate_evidence = []
            for candidate in equivalent:
                target_selector = candidate["target_model_selector"]
                target_view = target_views[str(target_selector)]
                candidate_evidence.append({
                    "target_model_selector": target_selector,
                    "projection": candidate,
                    "target_model_view_ref": target_view["capture_ref"],
                    "opaque_uncompared_tail": {
                        "offset_bytes": 0x24,
                        "width_bytes": 4,
                        "source_raw_hex": source_tail,
                        "target_raw_hex": bytes.fromhex(target_view["raw_hex"])[0x24:0x28].hex(),
                        "semantic_status": "unknown; excluded from this local consumer-equivalence comparison",
                    },
                })
            field(0x54, chosen["target_model_selector"],
                  "captured constructor-to-token-loader kind/token projection only",
                  {"selected_projection": chosen,
                   "equivalent_target_selectors": [item["target_model_selector"] for item in equivalent],
                   "equivalent_target_selector_candidates": candidate_evidence,
                   "constructor_and_loader_evidence": {
                       side: {key: item[key] for key in (
                           "constructor_ref", "constructor_entry", "loader_ref", "loader_entry",
                           "token_pointer_site", "token_string_constructor_site", "loader_call_site",
                           "input_ammo_id_domain")}
                       for side, item in constructors.items()},
                   "selection_rule": "minimum host selector among candidates with identical validated consumed kind/token and counter-pair signature",
                   "consumer_equivalence": {
                       "compared_model_view_offsets": [0, 4],
                       "model_kind_u32": chosen["model_kind_u32"],
                       "model_token_bytes_hex": chosen["model_token_bytes_hex"],
                       "counter_pair_signature": {
                           "source_category": chosen["source_counter_category"],
                           "target_category": chosen["target_counter_category"],
                           "mapping_decision": chosen["counter_mapping_decision"],
                       },
                       "scope": "only the captured constructor-to-token-loader projection; not model or Ammo identity",
                   },
                   "uncompared_model_view_tail": {
                       "offset_bytes": 0x24,
                       "width_bytes": 4,
                       "source_raw_hex": source_tail,
                       "target_values_differ": len({item["opaque_uncompared_tail"]["target_raw_hex"]
                                                    for item in candidate_evidence}) > 1,
                       "semantic_status": "unknown; no physical-origin/ordinal interpretation",
                   },
                   "scope": "local field projection only; parent Ammo identity, global selector mapping, other model consumers, asset identity, and runtime remain unproved"})
        elif source_selector != 0:
            unresolved.append({"offset_bytes": 0x54,
                               "reason": "model selection remains unassigned",
                               "candidate_projections": candidates,
                               "candidate_consumption_signatures_differ": len(candidate_groups) > 1,
                               "zero_selector_source_only": source_selector == 0})

        key = u32(raw, 0x10)
        wire = struct.pack("<H", key & 0xFFFF)
        signed_key = struct.unpack("<h", wire)[0]
        covered = {byte for fragment in fragments
                   for byte in range(fragment["offset_bytes"],
                                     fragment["offset_bytes"] + fragment["width_bytes"])}
        ordinal_role = _fixed_ordinal_role_constraint(root, source_id, raw)
        output.append({"source_ammo_id": source_id, "source_capture_ref": f"db/derived/equipment/cmbs_ammo_ghidra.json#/rows/{pos}",
                       "source_raw_hex": captured["raw_hex"], "target_ammo_index": None,
                       "target_ordinal_role_constraint": ordinal_role,
                       "primary_list_token_association_constraint": {
                           "status": "CONDITIONAL_GUN_RECEIVER_VPTR_REQUIRED",
                           "source_token_offset_bytes": 0, "source_token_width_bytes": 4,
                           "source_token_raw_hex": raw[0:4].hex(),
                           "source_token_u32": u32(raw, 0),
                           "scope": "consumer association only; does not project or rewrite Ammo +0",
                           "precondition": "nested receiver vptr equals either the captured ordinary Gun vtable or the specifically captured derived Gun vtable; the derived equivalence is proven only for slots 75/109, and caller captures do not establish either vptr for all receivers",
                           "same_target_primary_list_requirement": "after slot75 current/default alias resolution, the resolved token must equal the first DWORD of the intended target primary-list selector entry for the receiver's current primary index to return that slot ordinal; an ordinary input token passes through unchanged",
                           "lookup_terminator_and_bound": "zero first-DWORD terminates the scan; at most 24 selector entries are compared",
                           "not_found_behavior": "slot109 returns -1; slot75 signed-clamps it to ordinal 0 before indexing the same primary cache subvector",
                           "source_id_does_not_assign_target_ammo_identity": True,
                           "target_ammo_identity_assigned": False,
                           "target_primary_index_or_ordinal_assigned": False,
                           "field_fragment_created": False,
                           "evidence_ref": "#/native_ammo_plus0_primary_list_lookup_evidence"},
                       "primary_initializer_uses": primary_uses.get(source_id, []),
                       "target_persistent_key": None, "runtime_ready": False,
                       "field_fragments": sorted(fragments, key=lambda item: item["offset_bytes"]),
                       "projected_bytes": len(covered),
                       "unprojected_byte_offsets": sorted(set(range(108)) - covered),
                       "unresolved_fields": unresolved,
                       "source_key_wire_observation": {"source_dword_key": key, "writer_low_word_hex": wire.hex(),
                           "reader_signed_key": signed_key, "source_key_survives_wire_width": (signed_key & 0xFFFFFFFF) == key,
                           "existing_host_dword_key_indices": host_key_indices.get(key, []),
                           "requires_distinct_key_if_emitting_a_new_host_record": bool(host_key_indices.get(key)),
                           "candidate_reader_key_host_indices": host_key_indices.get(signed_key & 0xFFFFFFFF, []),
                           "observed_packed_u10_field": codec["source"]["content_key_catalog"]["ammo"]["rows"][source_id].get("observed_packed_u10_field"),
                           "packed_field_scope_ref": codec["source"]["content_key_catalog"]["ammo"].get("observed_packed_field_ref"),
                           "native_key_codec_ref": "db/derived/equipment/weapon_stream_codec.json#/target/content_key_catalog/ammo",
                           "observation_is_not_key_assignment": True}})
    return {"schema": "aio.primary-ammo-dependency-field-projections.v1",
            "source_title": "CMBS", "target_title": "CMSF2", "runtime_ready": False,
            "source_capture_stage": source["initialization_stage"],
            "prepared_name_namespace_input": str(namespace_path),
            "name_formatter_consumer_evidence": name_evidence,
            "native_ammo_plus28_preservation_evidence": ammo_plus28_evidence,
            "native_ammo_plus18_local_formula_evidence": ammo_plus18_evidence,
            "native_ammo_plus2c_conditional_preservation_evidence": ammo_plus2c_evidence,
            "native_ammo_plus68_startup_cache_evidence": ammo_plus68_evidence,
            "native_ammo_zero_linked_factory_input_evidence": ammo_zero_linked_factory_evidence,
            "native_ammo_replacement_table_fields_evidence": ammo_replacement_fields_evidence,
            "native_ammo_plus3c_integer_gate_evidence": ammo_plus3c_gate_evidence,
            "native_ammo_plus50_byte_clamp_gate_evidence": ammo_plus50_gate_evidence,
            "native_ammo_plus34_gun_slot_case2_evidence": ammo_plus34_case2_evidence,
            "native_ammo_plus0_primary_list_lookup_evidence": ammo_plus0_primary_list_lookup_evidence,
            "native_model_constructor_input_domains": {
                side: {"constructor_entry": item["constructor_entry"],
                       "constructor_ref": item["constructor_ref"],
                       **item["input_ammo_id_domain"]}
                for side, item in model["model_projection"]["constructor_and_loader"].items()},
            "selection": "all active primary initializer Ammo IDs" if all_active else "unmapped active primary initializer Ammo IDs",
            "complete_ammo_records_emitted": 0, "target_identities_assigned": 0,
            "rows": output,
            "summary": {"source_ammo_rows": len(output),
                        "primary_initializer_slot_uses": sum(len(row["primary_initializer_uses"]) for row in output),
                        "field_fragments": sum(len(row["field_fragments"]) for row in output),
                        "ammo_plus28_preservation_fragments": sum(
                            any(fragment["offset_bytes"] == 0x28 for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_plus18_local_formula_fragments": sum(
                            any(fragment["offset_bytes"] == 0x18 for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_plus1c_startup_input_fragments": sum(
                            any(fragment["offset_bytes"] == 0x1c for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_plus30_dispatch_input_fragments": sum(
                            any(fragment["offset_bytes"] == 0x30 for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_plus2c_conditional_preservation_fragments": sum(
                            any(fragment["offset_bytes"] == 0x2c for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_plus68_startup_cache_fragments": sum(
                            any(fragment["offset_bytes"] == 0x68 for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_zero_linked_factory_input_fragments_by_offset": {
                            f"0x{offset:02X}": sum(
                                any(fragment["offset_bytes"] == offset for fragment in row["field_fragments"])
                                for row in output)
                            for offset in (0x40, 0x44, 0x48, 0x4c)},
                        "ammo_plus64_replacement_zero_sentinel_fragments": sum(
                            any(fragment["offset_bytes"] == 0x64 for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_plus3c_integer_gate_fragments": sum(
                            any(fragment["offset_bytes"] == 0x3c for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_plus50_byte_clamp_gate_fragments": sum(
                            any(fragment["offset_bytes"] == 0x50 for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_plus34_gun_slot_case2_fragments": sum(
                            any(fragment["offset_bytes"] == 0x34 for fragment in row["field_fragments"])
                            for row in output),
                        "ammo_plus0_primary_list_token_constraints": len(output),
                        "projected_field_bytes": sum(row["projected_bytes"] for row in output)},
            "limits": ["Fragments from different consumers have separate scopes and do not constitute a native Ammo row.",
                       "Unprojected bytes remain source evidence; zero bytes are not silently filled or declared converted.",
                       "Host Ammo witnesses establish only class/secondary inputs, not parent identity or key mapping.",
                       "The +0x68 cache fragment is conditional on target input bits and branch, rounding state, and explicit replay; it does not reconstruct startup.",
                       "The +0x3C fragment preserves only source float32 bits for the captured signed integer gate; it does not write back CVTTSS2SI output or assign a host row identity.",
                       "The +0x50 fragment preserves only the source byte for the paired clamp gate; adjacent bytes and target row identity remain unknown.",
                       "The +0x34 fragment preserves only the source DWORD for the paired Gun slot-0x98 case-2 branch; it does not establish enum domain, initialization semantics, or Ammo identity.",
                       "The +0x64 fragment preserves only the source zero replacement sentinel; nonzero values remain unmapped CMBS Ammo row identities, and +0x5C/+0x60 are not projected on the zero-sentinel early-exit path.",
                       "Native Name, descriptor and Ammo registration, allocation, other consumers and runtime remain unproved."]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--name-namespace", type=Path, required=True)
    parser.add_argument("--all-active", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = export(args.root.resolve(), args.name_namespace.resolve(), args.all_active)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], ensure_ascii=False))


if __name__ == "__main__":
    main()
