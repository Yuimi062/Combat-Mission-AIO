#!/usr/bin/env python3
"""Translate primary ballistic-cache slot parameters and narrowly proved Ammo IDs.

Canonical row equality only supplies candidates. Descriptor/name/effect/class/
model dependencies are independently checked before any ID is bound. This is
neither a global Ammo map nor construction of live Ammo objects.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict, Counter
from pathlib import Path

from convert_cmbs_common_ammo import (
    ROOT, SOURCE_CAPTURE, HOST_CAPTURE, SOURCE_PROGRAM, HOST_PROGRAM, SOURCE_BASE, HOST_BASE,
    SOURCE_DESCRIPTOR_CAPTURE, HOST_DESCRIPTOR_CAPTURE, _capture_rows, _u32,
    _descriptor_binding_evidence, _dictionary_entry, _validate_class0_dependency,
    _validate_model_selector_one,
)


COEFFICIENTS = ("clamp-offset", "clamp-low", "clamp-high", "scale-input2", "angle-scale", "output-low", "output-high")
CALLER_WITNESSES = {
    "source": {"005bca87": "CMP ESI,0x18", "005bca90": "LEA EAX,[ESI + ESI*0x2]",
               "005bca93": "MOV ECX,dword ptr [EBX + EAX*0x4 + 0x24]", "005bca97": "TEST ECX,ECX",
               "005bca99": "JZ 0x005bcb08", "005bca9b": "MOVSS XMM1,dword ptr [EBX + EAX*0x4 + 0x2c]",
               "005bcaa1": "COMISS XMM1,XMM2", "005bcaa4": "MOVSS XMM0,dword ptr [EBX + 0x164]",
               "005bcaac": "JBE 0x005bcab5", "005bcaae": "MINSS XMM1,XMM0",
               "005bcab2": "MOVAPS XMM0,XMM1", "005bcab5": "MOVSS XMM2,dword ptr [EBX + EAX*0x4 + 0x28]",
               "005bcac2": "CALL 0x005b7d50"},
    "target": {"005b68c6": "CMP ESI,0x18", "005b68d0": "LEA EAX,[ESI + ESI*0x2]",
               "005b68d3": "MOV ECX,dword ptr [EBX + EAX*0x4 + 0x24]", "005b68d7": "TEST ECX,ECX",
               "005b68d9": "JZ 0x005b6948", "005b68db": "MOVSS XMM1,dword ptr [EBX + EAX*0x4 + 0x2c]",
               "005b68e1": "COMISS XMM1,XMM2", "005b68e4": "MOVSS XMM0,dword ptr [EBX + 0x164]",
               "005b68ec": "JBE 0x005b68f5", "005b68ee": "MINSS XMM1,XMM0",
               "005b68f2": "MOVAPS XMM0,XMM1", "005b68f5": "MOVSS XMM2,dword ptr [EBX + EAX*0x4 + 0x28]",
               "005b6902": "CALL 0x005b2070"},
}

PRIMARY_EFFECT_READS = {
    "source": {
        "program": SOURCE_PROGRAM, "function_entry": "00671920", "span_base": 0x00B5FD6C,
        "reads": {
            "00671b97": (0x00B5FD6C, "DIVSS XMM0,dword ptr [ESI + 0xb5fd6c]"),
            "00671c2a": (0x00B5FD70, "MULSS XMM0,dword ptr [ESI + 0xb5fd70]"),
            "00671bb3": (0x00B5FD74, "MULSS XMM0,dword ptr [ESI + 0xb5fd74]"),
            "00671bd5": (0x00B5FD78, "DIVSS XMM0,dword ptr [ESI + 0xb5fd78]"),
            "00671c07": (0x00B5FD78, "MOVSS XMM0,dword ptr [ESI + 0xb5fd78]"),
            "00671b83": (0x00B5FD7C, "MOVSS XMM0,dword ptr [ESI + 0xb5fd7c]"),
            "00671bc1": (0x00B5FD80, "MOVSS XMM0,dword ptr [ESI + 0xb5fd80]"),
            "00671bf9": (0x00B5FD84, "MOVSS XMM0,dword ptr [ESI + 0xb5fd84]"),
        },
        "effect_index_chain": (
            "iVar10 = *(int *)(&DAT_00af1894 + iVar13) * 0x18;",
            "iVar12 = *(int *)(&DAT_00b5ff4c + iVar10) * 0x20;",
            "*(float *)(&DAT_00b5fd6c + iVar12)",
        ),
        "cache_caller_entry": "005bf8f0", "cache_function": "00671920",
        "cache_call": "FUN_00671920(300,&DAT_00c047f0 + param_1 * 0x6c);",
        "cache_descriptor_flow": "iVar2 = *(int *)(&DAT_00af1898 + *(int *)(&DAT_00c04804 + param_1 * 0x6c) * 0x4c);",
    },
    "target": {
        "program": HOST_PROGRAM, "function_entry": "00669da0", "span_base": 0x00B23794,
        "reads": {
            "0066a017": (0x00B23794, "DIVSS XMM0,dword ptr [ESI + 0xb23794]"),
            "0066a0aa": (0x00B23798, "MULSS XMM0,dword ptr [ESI + 0xb23798]"),
            "0066a033": (0x00B2379C, "MULSS XMM0,dword ptr [ESI + 0xb2379c]"),
            "0066a055": (0x00B237A0, "DIVSS XMM0,dword ptr [ESI + 0xb237a0]"),
            "0066a087": (0x00B237A0, "MOVSS XMM0,dword ptr [ESI + 0xb237a0]"),
            "0066a003": (0x00B237A4, "MOVSS XMM0,dword ptr [ESI + 0xb237a4]"),
            "0066a041": (0x00B237A8, "MOVSS XMM0,dword ptr [ESI + 0xb237a8]"),
            "0066a079": (0x00B237AC, "MOVSS XMM0,dword ptr [ESI + 0xb237ac]"),
        },
        "effect_index_chain": (
            "iVar10 = *(int *)(&DAT_00adae04 + iVar13) * 0x18;",
            "iVar12 = *(int *)(&DAT_00b2364c + iVar10) * 0x20;",
            "*(float *)(&DAT_00b23794 + iVar12)",
        ),
        "cache_caller_entry": "005b9640", "cache_function": "00669da0",
        "cache_call": "FUN_00669da0(300,&DAT_00c02940 + param_1 * 0x6c);",
        "cache_descriptor_flow": "iVar2 = *(int *)(&DAT_00adae08 + *(int *)(&DAT_00c02954 + param_1 * 0x6c) * 0x4c);",
    },
}

EFFECT_CONSUMER_REFS = Path(".tmp/toolchain-batch31-primary-identity-effect-consumers/results")
EFFECT_CONSUMER_FUNCTIONS = Path(".tmp/toolchain-batch12-descriptor-record-consumers/results")
CACHE_CALLER_FUNCTIONS = Path(".tmp/toolchain-batch31-primary-identity-effect-consumers/results")
BALLISTIC_RESULTS = Path(".tmp/toolchain-batch32-primary-cache-ballistic-inputs/results")
PRIMARY_FACTORY_RESULTS = Path(".tmp/toolchain-batch11-primary-ammo/results")
EFFECT_OFFSETS = (0, 4, 8, 0xC, 0x10, 0x14, 0x18)


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _function(root: Path, side: str, task_id: str) -> tuple[dict, Path]:
    path = root / "results" / side / "tasks" / (task_id + ".json")
    details = path.parent.parent / _read(path)["details_ref"]
    capture = _read(details)
    if capture["function"]["listing_truncated"]:
        raise ValueError(f"Incomplete native function: {details}")
    return capture, details


def _name_normalization_evidence(root: Path, caller_results: Path, function_results: Path) -> dict:
    """Validate paired native raw-Ammo formatter callers and Name accessor captures."""
    root = root.resolve()
    caller_results = caller_results.resolve()
    function_results = function_results.resolve()
    specs = {
        "source": {"side": "cmbs", "program": SOURCE_PROGRAM,
                   "task": "source-name-row-context-00744d1d", "anchor": "00744d1d",
                   "call": "CALL 0x005c5880", "entry": "005c5880",
                   "prefix": [("00744d0d", "IMUL ECX,dword ptr [ESI + 0x8],0x6c"),
                              ("00744d11", "LEA EAX,[EBP + 0x4c]"),
                              ("00744d14", "PUSH EAX"), ("00744d15", "PUSH 0x0"),
                              ("00744d17", "ADD ECX,0xc047f0")],
                   "row_chain": [("005c58be", "MOV ESI,ECX"),
                                 ("005c58c3", "MOV ECX,dword ptr [ESI + 0x4]"),
                                 ("005c58d2", "MOV dword ptr [EBP + -0x38],ECX"),
                                 ("005c5951", "MOV ECX,dword ptr [EBP + -0x38]"),
                                 ("005c5961", "IMUL EAX,ECX,0x34"),
                                 ("005c596e", "ADD EAX,dword ptr [ESI + 0x5c]" )],
                   "field_load": ("005c58c3", "MOV ECX,dword ptr [ESI + 0x4]"),
                   "name_token": ("005c58f0", "MOV dword ptr [EBP + -0x2c],0x656d616e"),
                   "name_resolver": ("005c5911", "CALL 0x00479f20"),
                   "decomp_fragments": ["local_48 = *(int **)(param_1 + 4);", "0x34"]},
        "target": {"side": "cmsf2", "program": HOST_PROGRAM,
                   "task": "host-name-row-context-0073ce3d", "anchor": "0073ce3d",
                   "call": "CALL 0x005bf4f0", "entry": "005bf4f0",
                   "prefix": [("0073ce2d", "IMUL ECX,dword ptr [ESI + 0x8],0x6c"),
                              ("0073ce31", "LEA EAX,[EBP + 0x4c]"),
                              ("0073ce34", "PUSH EAX"), ("0073ce35", "PUSH 0x0"),
                              ("0073ce37", "ADD ECX,0xc02940")],
                   "row_chain": [("005bf52e", "MOV ESI,ECX"),
                                 ("005bf533", "MOV ECX,dword ptr [ESI + 0x4]"),
                                 ("005bf542", "MOV dword ptr [EBP + -0x38],ECX"),
                                 ("005bf5c1", "MOV ECX,dword ptr [EBP + -0x38]"),
                                 ("005bf5d1", "IMUL EAX,ECX,0x34"),
                                 ("005bf5de", "ADD EAX,dword ptr [ESI + 0x5c]")],
                   "field_load": ("005bf533", "MOV ECX,dword ptr [ESI + 0x4]"),
                   "name_token": ("005bf560", "MOV dword ptr [EBP + -0x2c],0x656d616e"),
                   "name_resolver": ("005bf581", "CALL 0x0047a660"),
                   "decomp_fragments": ["local_48 = *(int **)(param_1 + 4);", "0x34"]},
    }
    evidence = {}
    for role, spec in specs.items():
        task_path = caller_results / spec["side"] / "tasks" / f"{spec['task']}.json"
        task = _read(task_path)
        context = task.get("instruction_context", {})
        prefix = context.get("prefix_instructions", [])
        anchor = context.get("anchor_instruction", {})
        prefix_by_address = {row.get("address"): row.get("text") for row in prefix}
        prefix_rows = {row.get("address"): row for row in prefix}
        if (task.get("kind") != "instruction_context" or task.get("status") != "captured"
                or task.get("program", "").lstrip("/") != spec["program"].lstrip("/")
                or context.get("anchor_address") != spec["anchor"]
                or context.get("actual_before") != 5 or context.get("actual_after") != 0
                or anchor.get("address") != spec["anchor"] or anchor.get("text") != spec["call"]
                or anchor.get("instruction_bytes_status") != "complete"
                or len(bytes.fromhex(anchor.get("instruction_bytes_hex", ""))) != anchor.get("length_bytes")
                or any(prefix_by_address.get(address) != text for address, text in spec["prefix"])
                or any((row := prefix_rows.get(address)) is None
                       or row.get("instruction_bytes_status") != "complete"
                       or len(bytes.fromhex(row.get("instruction_bytes_hex", ""))) != row.get("length_bytes")
                       or not row.get("instruction_pcode_operand_snapshot")
                       for address, _ in spec["prefix"])):
            raise ValueError(f"{role}: incomplete or changed native raw-Ammo formatter caller context: {task_path}")
        function_path = function_results / spec["side"] / "functions" / f"{spec['entry']}_full-v1.json"
        capture, function = _native_function(function_path, spec["program"], spec["entry"])
        listing = {row.get("address"): row.get("text") for row in function.get("listing", [])}
        if (any(listing.get(site) != text for site, text in spec["row_chain"])
                or any(listing.get(site) != text for site, text in
                (spec["field_load"], spec["name_token"], spec["name_resolver"]))
                or any(fragment not in function.get("decompiled_code", "")
                       for fragment in spec["decomp_fragments"])):
            raise ValueError(f"{role}: native Name accessor evidence changed: {function_path}")
        evidence[role] = {
            "caller_task_ref": str(task_path.relative_to(root)) + "#/instruction_context",
            "caller_anchor": spec["anchor"], "caller_prefix_sites": [site for site, _ in spec["prefix"]],
            "caller_prefix_complete_bytes_and_typed_operands": True,
            "caller_function_owner": context.get("owner_function_entry"),
            "name_function_ref": str(function_path.relative_to(root)) + "#/function",
            "name_row_this_and_index_lookup_listing": [
                {"site": site, "instruction": text} for site, text in spec["row_chain"]],
            "name_field_load": {"site": spec["field_load"][0], "instruction": spec["field_load"][1]},
            "name_resource_token_site": spec["name_token"][0],
            "name_resource_lookup_site": spec["name_resolver"][0],
        }
    return {"scope": "paired native raw-Ammo formatter callers and title-local Ammo Name accessor; primary-cache scope is independently established by consumer evidence; does not prove dynamic execution",
            "source": evidence["source"], "target": evidence["target"]}


def _name_override_evidence(root: Path, token_results: Path, function_results: Path) -> dict:
    """Validate the paired formatter's +0x0C Name-section lookup path and exact tokens."""
    root = root.resolve()
    token_results = token_results.resolve()
    function_results = function_results.resolve()
    specs = {
        "source": {"side": "cmbs", "program": SOURCE_PROGRAM,
                   "task": "cmbs-ammo-name-override-section-token", "address": "00b97654",
                   "function": "005c5880", "this": ("005c58be", "MOV ESI,ECX"),
                   "type_load": ("005c58c6", "MOV EDX,dword ptr [ESI + 0x30]"),
                   "name": ("005c58c3", "MOV ECX,dword ptr [ESI + 0x4]"),
                   "name_test": ("005c58d5", "TEST ECX,ECX"),
                   "name_zero": ("005c58d7", "JZ 0x005c5a5f"),
                   "secondary": ("005c5a5f", "MOV ECX,dword ptr [ESI + 0x8]"),
                   "secondary_test": ("005c5a62", "TEST ECX,ECX"),
                   "secondary_zero": ("005c5a64", "JZ 0x005c5b51"),
                   "type_cmp": ("005c5b51", "CMP EDX,0x4"),
                   "type_non4": ("005c5b54", "JNZ 0x005c5eca"),
                   "guard": ("005c5ed2", "CMP dword ptr [ESI + 0xc],0x0"),
                   "guard_zero": ("005c5ed6", "JZ 0x005c5997"),
                   "second_arg_load": ("005c5edc", "MOV EAX,dword ptr [EBX + 0x8]"),
                   "second_arg_test": ("005c5edf", "TEST EAX,EAX"),
                   "second_arg": ("005c5ee1", "JNZ 0x005c599a"),
                   "load": ("005c5ef0", "MOV ESI,dword ptr [ESI + 0xc]"),
                   "save_index": ("005c5efd", "MOV dword ptr [EBP + -0x3c],ESI"),
                   "len": ("005c5ef6", "PUSH 0x4"),
                   "token": ("005c5ef8", "PUSH 0xb97654"),
                   "section_lookup": ("005c5f15", "CALL 0x00462270"),
                   "query": ("005c5f39", "CALL 0x0045e530"),
                   "bounds": [("005c5f28", "TEST ESI,ESI"), ("005c5f2a", "JS 0x005c5f8c"),
                              ("005c5f45", "MOV ECX,dword ptr [EBP + -0x3c]"),
                              ("005c5f6b", "CMP ECX,EAX"), ("005c5f6d", "JA 0x005c5f89"),
                              ("005c5f6f", "IMUL EAX,ECX,0x34")]},
        "target": {"side": "cmsf2", "program": HOST_PROGRAM,
                   "task": "cmsf2-ammo-name-override-section-token", "address": "00b95484",
                   "function": "005bf4f0", "this": ("005bf52e", "MOV ESI,ECX"),
                   "type_load": ("005bf536", "MOV EDX,dword ptr [ESI + 0x30]"),
                   "name": ("005bf533", "MOV ECX,dword ptr [ESI + 0x4]"),
                   "name_test": ("005bf545", "TEST ECX,ECX"),
                   "name_zero": ("005bf547", "JZ 0x005bf6cf"),
                   "secondary": ("005bf6cf", "MOV ECX,dword ptr [ESI + 0x8]"),
                   "secondary_test": ("005bf6d2", "TEST ECX,ECX"),
                   "secondary_zero": ("005bf6d4", "JZ 0x005bf7c1"),
                   "type_cmp": ("005bf7c1", "CMP EDX,0x4"),
                   "type_non4": ("005bf7c4", "JNZ 0x005bfb3a"),
                   "guard": ("005bfb42", "CMP dword ptr [ESI + 0xc],0x0"),
                   "guard_zero": ("005bfb46", "JZ 0x005bf607"),
                   "second_arg_load": ("005bfb4c", "MOV EAX,dword ptr [EBX + 0x8]"),
                   "second_arg_test": ("005bfb4f", "TEST EAX,EAX"),
                   "second_arg": ("005bfb51", "JNZ 0x005bf60a"),
                   "load": ("005bfb60", "MOV ESI,dword ptr [ESI + 0xc]"),
                   "save_index": ("005bfb6d", "MOV dword ptr [EBP + -0x3c],ESI"),
                   "len": ("005bfb66", "PUSH 0x4"),
                   "token": ("005bfb68", "PUSH 0xb95484"),
                   "section_lookup": ("005bfb85", "CALL 0x00451570"),
                   "query": ("005bfba9", "CALL 0x00460240"),
                   "bounds": [("005bfb98", "TEST ESI,ESI"), ("005bfb9a", "JS 0x005bfbfc"),
                              ("005bfbb5", "MOV ECX,dword ptr [EBP + -0x3c]"),
                              ("005bfbdb", "CMP ECX,EAX"), ("005bfbdd", "JA 0x005bfbf9"),
                              ("005bfbdf", "IMUL EAX,ECX,0x34")]},
    }
    evidence = {}
    for role, spec in specs.items():
        token_path = token_results / spec["side"] / "tasks" / f"{spec['task']}.json"
        token = _read(token_path)
        if (token.get("kind") != "exact_read" or token.get("status") != "captured"
                or token.get("program", "").lstrip("/") != spec["program"].lstrip("/")
                or token.get("address") != spec["address"] or token.get("read_length_bytes") != 4
                or token.get("bytes_read") != 4 or token.get("read_status") != "complete"
                or token.get("completeness") != "complete" or token.get("raw_hex") != "6e616d65"):
            raise ValueError(f"{role}: exact Name override section-token evidence changed: {token_path}")
        function_path = function_results / spec["side"] / "functions" / f"{spec['function']}_full-v1.json"
        _, function = _native_function(function_path, spec["program"], spec["function"])
        listing = {row.get("address"): row.get("text") for row in function.get("listing", [])}
        sites = [spec[key] for key in ("this", "type_load", "name", "name_test", "name_zero", "secondary", "secondary_test",
                                      "secondary_zero", "type_cmp", "type_non4", "guard", "guard_zero", "second_arg_load",
                                      "second_arg_test", "second_arg", "load", "save_index", "len", "token",
                                      "section_lookup", "query")] + spec["bounds"]
        if any(listing.get(site) != text for site, text in sites):
            raise ValueError(f"{role}: paired formatter +0x0C Name override Listing evidence changed: {function_path}")
        evidence[role] = {"token_exact_read_ref": str(token_path.relative_to(root)), "token_address": token["address"],
                          "token_raw_hex": token["raw_hex"], "formatter_function_ref": str(function_path.relative_to(root)) + "#/function",
                          "formatter_entry": spec["function"], "this_setup": spec["this"],
                          "type_field_load": spec["type_load"],
                          "zero_name_and_secondary_dispatch": [spec[k] for k in ("name", "name_test", "name_zero", "secondary", "secondary_test", "secondary_zero")],
                          "type4_exclusion": [spec["type_cmp"], spec["type_non4"]],
                          "general_override_guard_and_lookup": [spec[k] for k in ("guard", "guard_zero", "second_arg_load", "second_arg_test", "second_arg", "load", "save_index", "len", "token", "section_lookup", "query")],
                          "name_section_bounds_and_row_stride": spec["bounds"]}
    if evidence["source"]["token_raw_hex"] != evidence["target"]["token_raw_hex"]:
        raise ValueError("Source and host Name override section tokens differ")
    return {"scope": "paired raw-Ammo formatter +0x0C Name override path only; primary-cache reuse remains limited by independent consumer evidence; does not prove dynamic execution",
            "source": evidence["source"], "target": evidence["target"]}


def _native_function(path: Path, program: str, entry: str) -> tuple[dict, dict]:
    capture = _read(path)
    function = capture.get("function", {})
    if (capture.get("program", "").lstrip("/") != program.lstrip("/")
            or function.get("entry") != entry or function.get("listing_truncated") is not False
            or function.get("decompile_completed") is not True):
        raise ValueError(f"Incomplete native function capture: {path}")
    return capture, function

def _model_counter_consumer_evidence(root: Path, constructor_results: Path,
                                     loader_results: Path) -> dict:
    """Validate the captured local model-token and Ammo counter projections.

    The result covers only constructor-selected kind/token and the +0x58
    counter-category field. It does not establish whole Ammo identity, model
    asset equivalence, or runtime behavior.
    """
    import struct
    from convert_cmbs_ammo_counters import build_counter_mapping

    root = root.resolve()

    def result_root(path: Path, label: str) -> Path:
        candidate = path if path.is_absolute() else root / path
        candidate = candidate.resolve()
        if root not in candidate.parents:
            raise ValueError(f"{label}: result root escapes repository")
        return candidate

    constructor_results = result_root(constructor_results, "constructor")
    loader_results = result_root(loader_results, "loader")
    model_specs = {
        "source": {
            "side": "cmbs", "program": SOURCE_PROGRAM, "title": "CMBS",
            "constructor_entry": "005bb320", "constructor_count": 101,
            "maximum_native_ammo_index": 569,
            "ammo_base": SOURCE_BASE, "table_base": 0x00AF052C,
            "listing": {
                "005bb34a": "LEA EAX,[ECX + -0x1]",
                "005bb354": "CMP EAX,0x238",
                "005bb359": "JA 0x005bb488",
                "005bb35f": "IMUL EAX,ECX,0x6c",
                "005bb362": "MOV EAX,dword ptr [EAX + 0xc04844]",
                "005bb370": "LEA EDI,[EAX + EAX*0x4]",
                "005bb373": "TEST DL,DL",
                "005bb375": "JZ 0x005bb385",
                "005bb377": "CMP dword ptr [EDI*0x8 + 0xaf052c],0x3",
                "005bb37f": "JZ 0x005bb488",
                "005bb397": "LEA ECX,[EDI*0x8 + 0xaf0530]",
                "005bb3a9": "CALL 0x004605b0",
                "005bb42a": "PUSH 0x1",
                "005bb42c": "LEA EAX,[EBP + -0x28]",
                "005bb433": "PUSH EAX",
                "005bb434": "MOV ECX,ESI",
                "005bb436": "CALL 0x006406b0",
            },
            "loader_entry": "006406b0", "loader_count": 192,
            "lod_suffix_task": "source-model-loader-lod-suffix",
            "lod_suffix_address": "00b5e6c4",
            "loader_listing": {
                "006406fe": "PUSH ESI",
                "006406ff": "LEA ECX,[ECX + 0x54]",
                "00640705": "CALL 0x00693390",
                "006407bc": "PUSH 0x5",
                "006407be": "PUSH 0xb5e6c4",
                "006407c3": "LEA ECX,[EBP + -0x3c]",
                "006407c6": "CALL 0x004624c0",
                "006407cb": "PUSH 0xa",
                "006407d2": "CALL 0x0095c178",
                "006407e9": "LEA ECX,[EBP + -0x3c]",
                "006407ec": "PUSH EAX",
                "006407ed": "LEA EAX,[EBP + -0x24]",
                "006407f0": "PUSH EAX",
                "006407f1": "CALL 0x004624c0",
                "00640802": "LEA ECX,[ECX + 0x54]",
                "00640805": "CALL 0x00693390",
            },
            "lod_decompile_anchor": "FUN_004624c0(s__lod__00b5e6c4,5);",
            "base_loader": "FUN_00693390",
        },
        "host": {
            "side": "cmsf2", "program": HOST_PROGRAM, "title": "CMSF2",
            "constructor_entry": "005b5190", "constructor_count": 100,
            "maximum_native_ammo_index": 592,
            "ammo_base": HOST_BASE, "table_base": 0x00AD9854,
            "listing": {
                "005b51ba": "LEA EAX,[ECX + -0x1]",
                "005b51c4": "CMP EAX,0x24f",
                "005b51c9": "JA 0x005b52f8",
                "005b51cf": "IMUL EAX,ECX,0x6c",
                "005b51d2": "MOV EAX,dword ptr [EAX + 0xc02994]",
                "005b51e0": "LEA EDI,[EAX + EAX*0x4]",
                "005b51e3": "TEST DL,DL",
                "005b51e5": "JZ 0x005b51f5",
                "005b51e7": "CMP dword ptr [EDI*0x8 + 0xad9854],0x3",
                "005b51ef": "JZ 0x005b52f8",
                "005b5207": "LEA ECX,[EDI*0x8 + 0xad9858]",
                "005b5219": "CALL 0x00451430",
                "005b529a": "PUSH 0x1",
                "005b529c": "LEA EAX,[EBP + -0x28]",
                "005b52a3": "PUSH EAX",
                "005b52a4": "MOV ECX,ESI",
                "005b52a6": "CALL 0x006393e0",
            },
            "loader_entry": "006393e0", "loader_count": 192,
            "lod_suffix_task": "host-model-loader-lod-suffix",
            "lod_suffix_address": "00b21f4c",
            "loader_listing": {
                "00639452": "ADD dword ptr [ECX + 0x4],0x4",
                "00639435": "CALL 0x0068b720",
                "00639471": "JZ 0x006395ef",
                "006394ec": "PUSH 0x5",
                "006394ee": "PUSH 0xb21f4c",
                "006394f3": "LEA ECX,[EBP + -0x3c]",
                "006394f6": "CALL 0x004517c0",
                "006394fb": "PUSH 0xa",
                "00639502": "CALL 0x00953897",
                "00639519": "LEA ECX,[EBP + -0x3c]",
                "0063951c": "PUSH EAX",
                "0063951d": "LEA EAX,[EBP + -0x24]",
                "00639520": "PUSH EAX",
                "00639521": "CALL 0x004517c0",
                "00639532": "LEA ECX,[ECX + 0x54]",
                "00639535": "CALL 0x0068b720",
            },
            "lod_decompile_anchor": 'FUN_004517c0("-lod-",5);',
            "base_loader": "FUN_0068b720",
        },
    }

    def checked_function(path: Path, program: str, entry: str,
                         expected_count: int, sites: dict[str, str],
                         label: str) -> tuple[dict, dict]:
        capture, function = _native_function(path, program, entry)
        listing = function.get("listing", [])
        if (function.get("listing_instruction_count") != expected_count
                or len(listing) != expected_count):
            raise ValueError(f"{label}: Listing instruction count changed")
        listing_map = {item.get("address", "").lower(): item.get("text")
                       for item in listing}
        if len(listing_map) != len(listing):
            raise ValueError(f"{label}: duplicate or missing Listing addresses")
        if any(listing_map.get(address) != text for address, text in sites.items()):
            raise ValueError(f"{label}: required Listing evidence changed")
        return capture, function

    model_functions = {}
    for side, spec in model_specs.items():
        constructor_path = (constructor_results / spec["side"] / "functions"
                            / f'{spec["constructor_entry"]}_full-v1.json')
        _, constructor = checked_function(
            constructor_path, spec["program"], spec["constructor_entry"],
            spec["constructor_count"], spec["listing"], f"{side} model constructor")
        expected_field_displacement = spec["ammo_base"] + 0x54
        field_load = next((text for address, text in spec["listing"].items()
                           if address in ("005bb362", "005b51d2")), None)
        expected_field_load = (
            f"MOV EAX,dword ptr [EAX + 0x{expected_field_displacement:x}]")
        if field_load != expected_field_load:
            raise ValueError(f"{side}: Ammo +0x54 constructor load does not match row base")

        loader_path = (loader_results / spec["side"] / "functions"
                       / f'{spec["loader_entry"]}_full-v1.json')
        _, loader = checked_function(
            loader_path, spec["program"], spec["loader_entry"],
            spec["loader_count"], spec["loader_listing"], f"{side} model loader")
        suffix_task_path = (loader_results / spec["side"] / "tasks"
                            / f'{spec["lod_suffix_task"]}.json')
        suffix_task = _read(suffix_task_path)
        if (suffix_task.get("kind") != "exact_read" or suffix_task.get("status") != "captured"
                or suffix_task.get("program", "").lstrip("/") != spec["program"].lstrip("/")
                or suffix_task.get("task_id") != spec["lod_suffix_task"]
                or suffix_task.get("address") != spec["lod_suffix_address"]
                or suffix_task.get("read_length_bytes") != 5
                or suffix_task.get("bytes_read") != 5 or suffix_task.get("read_status") != "complete"
                or suffix_task.get("completeness") != "complete"
                or suffix_task.get("raw_hex") != "2d6c6f642d"):
            raise ValueError(f"{side}: captured five-byte -lod- token read changed")
        token_push = next((text for text in spec["loader_listing"].values()
                           if text.startswith("PUSH 0x") and text.endswith(spec["lod_suffix_address"][-6:])), None)
        if token_push is None or "PUSH 0x5" not in spec["loader_listing"].values():
            raise ValueError(f"{side}: loader Listing no longer passes the exact -lod- token and length 5")
        model_functions[side] = {
            "constructor_ref": str(constructor_path.relative_to(root)).replace("\\", "/") + "#/function/listing",
            "constructor_entry": spec["constructor_entry"],
            "constructor_instruction_count": spec["constructor_count"],
            "ammo_row_stride_bytes": 0x6C,
            "input_ammo_id_domain": {
                "minimum_inclusive": 1,
                "maximum_inclusive": spec["maximum_native_ammo_index"],
                "unsigned_guard_expression": "uint32(Ammo_index - 1) <= maximum_inclusive - 1",
                "input_register": "ECX",
                "guard_sites": {site: text for site, text in spec["listing"].items()
                                if text.startswith(("LEA EAX,[ECX + -0x1]", "CMP EAX,0x", "JA 0x"))},
                "zero_index_rejected": True,
                "appended_native_rows_accepted_without_consumer_change": False,
                "scope": "captured model constructor only; no global Ammo bound claim"},
            "model_selector_offset_bytes": 0x54,
            "indexed_view_base": f"0x{spec['table_base']:08X}",
            "indexed_view_stride_bytes": 0x28,
            "optional_argument_kind3_gate_sites": {
                site: text for site, text in spec["listing"].items()
                if text in ("TEST DL,DL", "JZ 0x005bb385", "JZ 0x005b51f5",
                            "CMP dword ptr [EDI*0x8 + 0xaf052c],0x3",
                            "CMP dword ptr [EDI*0x8 + 0xad9854],0x3",
                            "JZ 0x005bb488", "JZ 0x005b52f8")},
            "token_pointer_site": next(site for site, text in spec["listing"].items()
                                       if text.startswith("LEA ECX,[EDI*0x8 +")),
            "token_string_constructor_site": next(site for site, text in spec["listing"].items()
                                                   if text.startswith("CALL 0x004")),
            "loader_call_site": next(site for site, text in spec["listing"].items()
                                      if text == f"CALL 0x{spec['loader_entry']}"),
            "loader_ref": str(loader_path.relative_to(root)).replace("\\", "/") + "#/function",
            "lod_suffix_exact_read_ref": str(suffix_task_path.relative_to(root)).replace("\\", "/"),
            "lod_suffix_raw_hex": suffix_task["raw_hex"],
            "lod_suffix_address": spec["lod_suffix_address"],
            "lod_suffix_listing_push": token_push,
            "lod_suffix_length_listing_push": "PUSH 0x5",
            "lod_suffix_listing_push_site": next(
                site for site, text in spec["loader_listing"].items() if text == token_push),
            "lod_suffix_length_listing_push_site": next(
                site for site, text in spec["loader_listing"].items() if text == "PUSH 0x5"),
            "constructor_loader_flag_push_one_site": next(
                site for site, text in spec["listing"].items() if text == "PUSH 0x1"),
            "loader_entry": spec["loader_entry"],
            "loader_instruction_count": spec["loader_count"],
            "loader_lookup_sites": spec["loader_listing"],
            "base_and_lod_name_path": "full Listing shows the base loader call and PUSH 5 plus the exact captured '-lod-' token pointer; decimal suffix interpretation is not inferred from decompiler labels",
            "not_proved": "asset bytes, resolver outputs, final model-object vptr, runtime behavior",
        }

    model_path = root / "db/derived/equipment/cmbs_ammo_model_selectors.json"
    model_doc = _read(model_path)
    model_specs_by_side = {
        "source": {"title": "CMBS", "program": SOURCE_PROGRAM,
                   "base": 0x00AF052C},
        "host": {"title": "CMSF2", "program": HOST_PROGRAM,
                 "base": 0x00AD9854},
    }
    model_views = {}
    unsupported_model_views = {}
    for side, spec in model_specs_by_side.items():
        view_table = model_doc.get(side, {})
        if (view_table.get("schema") != "aio.ammo.model-consumer-views.v1"
                or view_table.get("title") != spec["title"]
                or view_table.get("program", "").lstrip("/") != spec["program"].lstrip("/")
                or view_table.get("index_stride") != 0x28
                or int(view_table.get("indexed_view_base", "0"), 16) != spec["base"]):
            raise ValueError(f"{side}: model view metadata or 0x28 geometry changed")
        model_views[side] = {}
        unsupported_model_views[side] = []
        seen_ids = set()
        for index, row in enumerate(view_table.get("views", [])):
            if not isinstance(row, dict) or not isinstance(row.get("id"), int):
                raise ValueError(f"{side}: malformed indexed model view at row {index}")
            selector = row["id"]
            if selector in seen_ids:
                raise ValueError(f"{side}: duplicate model selector {selector}")
            seen_ids.add(selector)
            raw = bytes.fromhex(row.get("raw_hex", ""))
            expected_address = spec["base"] + selector * 0x28
            if (len(raw) != 0x28 or row.get("view_is_full_logical_row") is not False
                    or int(row.get("address", "0"), 16) != expected_address):
                raise ValueError(f"{side}: selector {selector} view bytes/address are incomplete")
            raw_kind = struct.unpack_from("<I", raw, 0)[0]
            token_region = raw[4:0x24]
            terminator = token_region.find(b"\0")
            token_bytes = token_region[:terminator] if terminator >= 0 else b""
            token_text = None
            token_error = None
            if terminator <= 0:
                token_error = "empty token" if terminator == 0 else "missing NUL terminator"
            else:
                try:
                    token_text = token_bytes.decode("ascii")
                except UnicodeDecodeError:
                    token_error = "token is not ASCII"
            view = {
                "selector": selector, "address": row["address"],
                "capture_ref": f"db/derived/equipment/cmbs_ammo_model_selectors.json#/{side}/views/{index}",
                "raw_hex": raw.hex(),
                "kind_u32": raw_kind, "token_bytes_hex": token_bytes.hex(),
                "token": token_text, "consumed_view_offsets": [0, 4],
                "opaque_uncompared_tail_offset_bytes": 0x24,
            }
            if row.get("kind_u32") != raw_kind:
                raise ValueError(f"{side}: selector {selector} kind metadata disagrees with raw bytes")
            if token_error is None and (row.get("model_token_bytes_hex") != token_bytes.hex()
                                        or row.get("model_token") != token_text):
                raise ValueError(f"{side}: selector {selector} token metadata disagrees with raw bytes")
            if raw_kind == 0 and token_error is None:
                model_views[side][str(selector)] = view
            else:
                unsupported_model_views[side].append({
                    **view, "reason": (f"unsupported kind {raw_kind}" if raw_kind != 0
                                         else token_error),
                })

    counter_native_path = root / "analysis/porting_wave31_ammo_counter_native.json"
    counter_native = _read(counter_native_path)
    source_names = _read(root / "db/dictionaries/cmbs_names.json")
    host_names = _read(root / "db/dictionaries/cmsf2_names.json")
    counter_mapping = build_counter_mapping(counter_native, source_names, host_names)
    source_counter_by_id = {row.get("category"): row for row in counter_mapping["source_views"]}
    host_counter_by_id = {row.get("category"): row for row in counter_mapping["host_views"]}
    counter_pairs = {}
    unsupported_counter_pairs = []
    for decision in counter_mapping["decisions"]:
        source_category = decision.get("source_category")
        host_category = decision.get("host_category")
        source_counter = source_counter_by_id.get(source_category)
        host_counter = host_counter_by_id.get(host_category)
        reason = None
        source_name = host_name = None
        source_name_position = host_name_position = None
        if (decision.get("status") != "EXACT_COUNTER_VIEW"
                or not isinstance(host_category, int)
                or decision.get("exact_host_candidates") != [host_category]
                or counter_mapping["mappings"].get(str(source_category)) != host_category):
            reason = "counter mapping is not a unique exact view"
        elif source_counter is None or host_counter is None:
            reason = "captured counter view is missing"
        else:
            source_name, source_name_position = _dictionary_entry(
                root, ROOT / "db/dictionaries/cmbs_names.json", source_counter["name_index"], "CMBS")
            host_name, host_name_position = _dictionary_entry(
                root, ROOT / "db/dictionaries/cmsf2_names.json", host_counter["name_index"], "CMSF2")
            if (source_counter.get("name_text") != host_counter.get("name_text")
                    or source_name.get("text") != source_counter.get("name_text")
                    or host_name.get("text") != host_counter.get("name_text")
                    or source_name.get("translations", {}) != host_name.get("translations", {})
                    or source_counter.get("flags_hex") != host_counter.get("flags_hex")
                    or source_counter.get("icon_hex") != host_counter.get("icon_hex")):
                reason = "Name text/translations, flags, or icon bytes differ"
        if reason:
            unsupported_counter_pairs.append({"source_category": source_category,
                                              "host_category": host_category,
                                              "reason": reason,
                                              "mapping_decision": decision})
            continue
        counter_pairs[str(source_category)] = {
            "source_category": source_category, "host_category": host_category,
            "mapping_decision": decision,
            "source_view": {**source_counter,
                            "dictionary_ref": f"db/dictionaries/cmbs_names.json#/{source_name_position}",
                            "translations": source_name.get("translations", {})},
            "host_view": {**host_counter,
                          "dictionary_ref": f"db/dictionaries/cmsf2_names.json#/{host_name_position}",
                          "translations": host_name.get("translations", {})},
        }

    wave32_path = root / "analysis/porting_wave32_infantry_smallarm_evidence.json"
    wave32 = _read(wave32_path)
    vector_read_index, vector_read = next(((index, row) for index, row in
                                           enumerate(wave32.get("paired_field_reads", []))
                                           if row.get("domain") == "Ammo counter-category vector index"),
                                          (None, None))
    expected_read = {
        "source_address": "0x00C04848", "source_base": "0x00C047F0", "source_offset": "0x58",
        "target_address": "0x00C02998", "target_base": "0x00C02940", "target_offset": "0x58",
        "width_bytes": 4,
        "source_instruction": "0x005C2060 MOV EAX,[EAX+0xC04848]",
        "target_instruction": "0x005BBD70 MOV EAX,[EAX+0xC02998]",
    }
    if vector_read is None or any(vector_read.get(key) != value for key, value in expected_read.items()):
        raise ValueError("Wave32 paired +0x58 field-read evidence changed")
    source_window_path = root / "analysis/porting_wave31_ammo_unowned_listing.json"
    source_window = _read(source_window_path)
    source_site = source_window.get("0x005C2060", {})
    if (source_window.get("program", "").lstrip("/") != SOURCE_PROGRAM.lstrip("/")
            or source_site.get("instruction") != "MOV EAX,dword ptr [EAX + 0xc04848]"
            or "005c2066: ADD dword ptr [EDX + EAX*0x4],ESI" not in source_site.get("context_after", [])):
        raise ValueError("source unowned +0x58 Listing/vector-update context changed")
    host_listing_path = root / "analysis/porting_wave32_root_listing_review.json"
    host_review = _read(host_listing_path)
    host_function_index, host_function = next(((index, item) for index, item in
                                               enumerate(host_review.get("functions", []))
                                               if item.get("program") == "CM Shock Force 2.exe"
                                               and any(row.get("address") == "005bbd70"
                                                       for row in item.get("instructions", []))),
                                              (None, None))
    if host_function is None:
        raise ValueError("host paired +0x58 Listing window is missing")
    host_instructions = {row.get("address"): row.get("instruction")
                         for row in host_function.get("instructions", [])}
    if (host_instructions.get("005bbd70") != "MOV EAX,dword ptr [EAX + 0xc02998]"
            or host_instructions.get("005bbd76") != "ADD dword ptr [EDX + EAX*0x4],ESI"):
        raise ValueError("host +0x58 Listing/vector-update context changed")

    return {
        "schema": "aio.primary-ammo-model-counter-consumer-evidence.v1",
        "scope": "paired constructor-selected model kind/token projection and +0x58 counter field projection only",
        "model_projection": {
            "source": model_views["source"], "host": model_views["host"],
            "unsupported_source_views": unsupported_model_views["source"],
            "unsupported_host_views": unsupported_model_views["host"],
            "constructor_and_loader": model_functions,
            "supported_record_type": "kind 0 with nonempty NUL-terminated ASCII token; only raw DWORD kind and token bytes [4, first NUL < 0x24) are compared",
            "host_duplicate_token_views_are_not_used_as_a_global_selector_map": True,
        },
        "counter_projection": {
            "mapping_ref": "analysis/porting_wave31_ammo_counter_native.json plus CMBS/CMSF2 Name dictionaries, recomputed with build_counter_mapping",
            "supported_category_pairs": counter_pairs,
            "unsupported_category_pairs": unsupported_counter_pairs,
            "field_read_and_vector_update_ref": f"analysis/porting_wave32_infantry_smallarm_evidence.json#/paired_field_reads/{vector_read_index}",
            "source_listing_window_ref": "analysis/porting_wave31_ammo_unowned_listing.json#/0x005C2060",
            "host_listing_window_ref": f"analysis/porting_wave32_root_listing_review.json#/functions/{host_function_index}",
            "scope_limit": "title-local inventory counter category projection; not whole Ammo identity",
        },
        "batch81_findings_ref": ".tmp/toolchain-batch81-ammo-model-consumer-findings.json",
        "limitations": [
            "No whole Ammo identity, global selector mapping, resource asset byte equivalence, resolver-output equivalence, final model-object vptr, or runtime proof.",
            "Only captured kind-0/token selectors and recomputed unique category pairs with matching Name text/translations, flags, and icon bytes are supported; values 6/8 and 20/33 are observed examples, not qualification gates.",
            "The native model constructor independently rejects Ammo indices outside its captured input domain; matching model fields does not connect private or appended rows.",
            "Model view bytes at +0x24 are opaque and are not compared.",
        ],
    }


def _model_counter_pair(source_raw: bytes, target_raw: bytes,
                        evidence: dict) -> dict:
    """Return only the proved model and counter field projections for one pair."""
    if len(source_raw) != 0x6C or len(target_raw) != 0x6C:
        raise ValueError("model/counter projection requires exact 0x6C Ammo rows")
    if evidence.get("schema") != "aio.primary-ammo-model-counter-consumer-evidence.v1":
        raise ValueError("missing validated model/counter consumer evidence")
    source_selector = _u32(source_raw, 0x54)
    target_selector = _u32(target_raw, 0x54)
    source_category = _u32(source_raw, 0x58)
    target_category = _u32(target_raw, 0x58)
    model = evidence.get("model_projection", {})
    counter = evidence.get("counter_projection", {})
    source_view = model.get("source", {}).get(str(source_selector))
    host_view = model.get("host", {}).get(str(target_selector))
    if source_view is None or host_view is None:
        raise ValueError("Ammo +0x54 selector lacks a captured supported kind-0/token view")
    if (source_view.get("kind_u32") != 0 or host_view.get("kind_u32") != 0
            or not source_view.get("token_bytes_hex")
            or source_view.get("token_bytes_hex") != host_view.get("token_bytes_hex")):
        raise ValueError("Ammo +0x54 selected kind/token bytes differ")
    counter_pair = counter.get("supported_category_pairs", {}).get(str(source_category))
    if (counter_pair is None or counter_pair.get("source_category") != source_category
            or counter_pair.get("host_category") != target_category):
        raise ValueError("Ammo +0x58 category pair lacks verified exact consumer projection")
    return {
        "source_model_selector": source_selector,
        "target_model_selector": target_selector,
        "model_kind_u32": source_view["kind_u32"],
        "model_token_bytes_hex": source_view["token_bytes_hex"],
        "model_projection_refs": {
            "source": source_view["capture_ref"], "target": host_view["capture_ref"]},
        "source_counter_category": source_category,
        "target_counter_category": target_category,
        "counter_projection_ref": counter["field_read_and_vector_update_ref"],
        "counter_mapping_decision": counter_pair["mapping_decision"],
        "counter_name_translation_refs": {
            "source": counter_pair["source_view"]["dictionary_ref"],
            "target": counter_pair["host_view"]["dictionary_ref"],
        },
        "scope": "local consumed-field projection only; parent candidate/key/descriptor/name/model guards remain independently required",
    }


def _class_secondary_primary_pair(root: Path, source_id: int, target_id: int,
                                  source_raw: bytes, target_raw: bytes,
                                  ballistic_rule: dict) -> dict:
    """Validate the bounded primary-initializer simple-branch class projection."""
    class_doc = _read(root / "db/derived/equipment/cmbs_ammo_class38_wave33.json")
    if class_doc.get("schema") != "aio.ammo.class38.consumer_views.v1":
        raise ValueError("missing captured class/secondary raw views")

    def view(title: str, ammo_id: int, raw: bytes) -> tuple[dict, dict, dict]:
        side = class_doc[title]
        expected_geometry = ({"class_view_capture_base": "0x00A9C078", "class_view_stride": 120,
                              "secondary_view_capture_base": "0x00AF2470", "secondary_view_stride": 32}
                             if title == "source" else
                             {"class_view_capture_base": "0x00ADBB10", "class_view_stride": 120,
                              "secondary_view_capture_base": "0x00ADCFB0", "secondary_view_stride": 32})
        if any(side.get(field) != value for field, value in expected_geometry.items()):
            raise ValueError(f"{title}: captured class/secondary view geometry differs from initializer Listing")
        ammo_rows = {row["ammo_id"]: row for row in side["ammo_rows"]}
        ammo_row = ammo_rows.get(ammo_id)
        class_index = _u32(raw, 0x38)
        if (ammo_row is None or ammo_row.get("class38_index") != class_index
                or ammo_row.get("class_view_index") != class_index):
            raise ValueError("Ammo +0x38 does not resolve to its captured class view")
        class_rows = {row["class_view_index"]: (index, row)
                      for index, row in enumerate(side["referenced_class_views"])}
        class_entry = class_rows.get(class_index)
        if class_entry is None:
            raise ValueError("class index lacks a captured class view")
        class_position, class_row = class_entry
        class_raw = bytes.fromhex(class_row["raw_hex"])
        class_address = int(side["class_view_capture_base"], 16) + class_index * side["class_view_stride"]
        if (len(class_raw) != 120 or int(class_row["address"], 16) != class_address
                or class_row["stride"] != 120 or _u32(class_raw, 0) != class_index
                or _u32(class_raw, 4) != ammo_row.get("secondary_view_index")
                or _u32(class_raw, 4) != class_row.get("nested_secondary_index")
                or str(ammo_id) not in (class_row["source_ammo_ids"].split()
                                       if isinstance(class_row["source_ammo_ids"], str)
                                       else [str(value) for value in class_row["source_ammo_ids"]])):
            raise ValueError("class view identity, address, or nested secondary reference mismatch")
        secondary_index = ammo_row["secondary_view_index"]
        secondary_rows = {row["secondary_view_index"]: (index, row)
                          for index, row in enumerate(side["referenced_secondary_views"])}
        secondary_entry = secondary_rows.get(secondary_index)
        if secondary_entry is None:
            raise ValueError("secondary index lacks a captured row")
        secondary_position, secondary_row = secondary_entry
        secondary_raw = bytes.fromhex(secondary_row["raw_hex"])
        secondary_address = int(side["secondary_view_capture_base"], 16) + secondary_index * side["secondary_view_stride"]
        if (len(secondary_raw) != 32 or int(secondary_row["address"], 16) != secondary_address
                or secondary_row["stride"] != 32 or _u32(secondary_raw, 0) != secondary_index
                or class_index not in (secondary_row["referencing_class_view_indices"]
                                       if isinstance(secondary_row["referencing_class_view_indices"], list)
                                       else [int(value) for value in secondary_row["referencing_class_view_indices"].split()])):
            raise ValueError("secondary view identity, address, or class reference mismatch")
        return ammo_row, class_row, {"raw": class_raw, "secondary_row": secondary_row, "secondary_raw": secondary_raw,
                                     "class_capture_ref": f"db/derived/equipment/cmbs_ammo_class38_wave33.json#/{title}/referenced_class_views/{class_position}",
                                     "secondary_capture_ref": f"db/derived/equipment/cmbs_ammo_class38_wave33.json#/{title}/referenced_secondary_views/{secondary_position}",
                                     "class_base": side["class_view_capture_base"], "class_stride": side["class_view_stride"],
                                     "secondary_base": side["secondary_view_capture_base"], "secondary_stride": side["secondary_view_stride"]}

    source_ammo, source_class, source_view = view("source", source_id, source_raw)
    target_ammo, target_class, target_view = view("target", target_id, target_raw)
    if (source_view["raw"] != target_view["raw"]
            or source_view["secondary_raw"] != target_view["secondary_raw"]):
        raise ValueError("class or nested secondary views differ")
    source_secondary, target_secondary = source_view["secondary_raw"], target_view["secondary_raw"]
    if source_secondary[4] == 0:
        raise ValueError("captured secondary byte +4 does not enter the simple branch")

    sites = {
        "source": {"entry": "005b7d50", "program": SOURCE_PROGRAM, "path": root / ".tmp/toolchain-batch11-primary-ammo/results/cmbs/functions/005b7d50_full-v1.json",
                   "expected": {"005b7dd1": "IMUL EDI,ECX,0x6c", "005b7dd9": "MOV EAX,dword ptr [EDI + 0xc04828]", "005b7ddf": "MOV ESI,EAX", "005b7de1": "SHL ESI,0x4", "005b7de4": "SUB ESI,EAX", "005b7ded": "SHL EAX,0x5", "005b7df0": "ADD EAX,0xaf2470", "005b7df5": "MOVUPS XMM1,xmmword ptr [EAX]", "005b7dc9": "DIVSS XMM3,dword ptr [0x00bf615c]", "005b7de6": "MOV EAX,dword ptr [ESI*0x8 + 0xa9c07c]", "005b7dfc": "PSRLDQ XMM1,0x4", "005b7e01": "MOVD EAX,XMM1", "005b7e09": "TEST AL,AL", "005b7e0b": "JZ 0x005b7eb5", "005b7e2d": "MOV ECX,dword ptr [ECX*0x8 + 0xa9c07c]", "005b7e56": "MOVUPS XMM1,xmmword ptr [ECX + 0xaf2470]", "005b7e64": "PSRLDQ XMM1,0x4", "005b7e69": "MOVD EAX,XMM1", "005b7e71": "SHR EAX,0x8", "005b7e74": "TEST AL,AL", "005b7e76": "JNZ 0x005b7e7c", "005b7e78": "MOV AL,0x1", "005b7e7c": "XOR AL,AL", "005b7e7e": "MOVSS XMM0,dword ptr [ESI*0x8 + 0xa9c088]", "005b7e8c": "MOV byte ptr [EDX + 0xc],AL", "005b7e91": "MOV dword ptr [EDX],0xb9bc40", "005b7e97": "MOVSS dword ptr [EDX + 0x4],XMM3", "005b7e9c": "MOVSS dword ptr [EDX + 0x8],XMM0"}},
        "target": {"entry": "005b2070", "program": HOST_PROGRAM, "path": root / ".tmp/toolchain-batch11-primary-ammo/results/cmsf2/functions/005b2070_full-v1.json",
                   "expected": {"005b20f1": "IMUL EDI,ECX,0x6c", "005b20f9": "MOV EAX,dword ptr [EDI + 0xc02978]", "005b20ff": "MOV ESI,EAX", "005b2101": "SHL ESI,0x4", "005b2104": "SUB ESI,EAX", "005b210d": "SHL EAX,0x5", "005b2110": "ADD EAX,0xadcfb0", "005b2115": "MOVUPS XMM1,xmmword ptr [EAX]", "005b20e9": "DIVSS XMM3,dword ptr [0x00bf3d3c]", "005b2106": "MOV EAX,dword ptr [ESI*0x8 + 0xadbb14]", "005b211c": "PSRLDQ XMM1,0x4", "005b2121": "MOVD EAX,XMM1", "005b2129": "TEST AL,AL", "005b212b": "JZ 0x005b21d5", "005b214d": "MOV ECX,dword ptr [ECX*0x8 + 0xadbb14]", "005b2176": "MOVUPS XMM1,xmmword ptr [ECX + 0xadcfb0]", "005b2184": "PSRLDQ XMM1,0x4", "005b2189": "MOVD EAX,XMM1", "005b2191": "SHR EAX,0x8", "005b2194": "TEST AL,AL", "005b2196": "JNZ 0x005b219c", "005b2198": "MOV AL,0x1", "005b219c": "XOR AL,AL", "005b219e": "MOVSS XMM0,dword ptr [ESI*0x8 + 0xadbb20]", "005b21ac": "MOV byte ptr [EDX + 0xc],AL", "005b21b1": "MOV dword ptr [EDX],0xb99eb8", "005b21b7": "MOVSS dword ptr [EDX + 0x4],XMM3", "005b21bc": "MOVSS dword ptr [EDX + 0x8],XMM0"}},
    }
    listing_refs = {}
    for role, spec in sites.items():
        _, function = _native_function(spec["path"], spec["program"], spec["entry"])
        listing = {item.get("address", "").lower(): item.get("text") for item in function.get("listing", [])}
        if any(listing.get(address) != text for address, text in spec["expected"].items()):
            raise ValueError(f"{role}: primary initializer class/secondary branch Listing changed")
        listing_refs[role] = {"function_ref": str(spec["path"].relative_to(root)) + "#/function/listing",
                              "entry": spec["entry"], "sites": spec["expected"]}
    scale = ballistic_rule.get("source", {}).get("coefficients", {}).get("scale-input2")
    host_scale = ballistic_rule.get("target", {}).get("coefficients", {}).get("scale-input2")
    if (not scale or not host_scale or scale.get("raw_hex") != host_scale.get("raw_hex")
            or scale.get("address", "").lower() != "00bf615c"
            or host_scale.get("address", "").lower() != "00bf3d3c"
            or len(bytes.fromhex(scale["raw_hex"])) != 4):
        raise ValueError("simple-branch class scale-input2 proof is missing or differs")
    return {
        "source_class38_index": source_ammo["class38_index"],
        "target_class38_index": target_ammo["class38_index"],
        "source_secondary_index": source_ammo["secondary_view_index"],
        "target_secondary_index": target_ammo["secondary_view_index"],
        "source_class_view_address": source_class["address"],
        "target_class_view_address": target_class["address"],
        "source_class_view_raw_hex": source_view["raw"].hex(),
        "target_class_view_raw_hex": target_view["raw"].hex(),
        "source_class_capture_ref": source_view["class_capture_ref"],
        "target_class_capture_ref": target_view["class_capture_ref"],
        "source_class_view_base": source_view["class_base"], "target_class_view_base": target_view["class_base"],
        "source_class_view_stride": source_view["class_stride"], "target_class_view_stride": target_view["class_stride"],
        "source_secondary_view_address": source_view["secondary_row"]["address"],
        "target_secondary_view_address": target_view["secondary_row"]["address"],
        "source_secondary_view_raw_hex": source_secondary.hex(),
        "target_secondary_view_raw_hex": target_secondary.hex(),
        "source_secondary_capture_ref": source_view["secondary_capture_ref"],
        "target_secondary_capture_ref": target_view["secondary_capture_ref"],
        "source_secondary_view_base": source_view["secondary_base"], "target_secondary_view_base": target_view["secondary_base"],
        "source_secondary_view_stride": source_view["secondary_stride"], "target_secondary_view_stride": target_view["secondary_stride"],
        "simple_branch_conditions": {"secondary_byte_4_nonzero": True,
                                      "source_byte_4": source_secondary[4], "target_byte_4": target_secondary[4],
                                      "source_byte_5": source_secondary[5], "target_byte_5": target_secondary[5],
                                      "result_flag_from_byte_5": 0 if source_secondary[5] != 0 else 1},
        "consumed_projection": {"class_plus_04_selects_secondary": True,
                                "class_plus_10_float_output_offset": 8,
                                "scale_input2_source": scale["raw_hex"], "scale_input2_target": host_scale["raw_hex"],
                                "scale_input2_evidence_refs": {"source": scale["evidence_ref"], "target": host_scale["evidence_ref"]}},
        "initializer_listing_evidence": listing_refs,
        "scope": "primary-cache reuse simple branch only; exact 120-byte class and 32-byte secondary rows; no chart branch, other class consumer, or global class map equivalence",
        "conditional_result_scope": "field projection under the same incoming XMM2 numerator, scale-input2 coefficient bits, and relevant floating-point environment; DIVSS output at +4 is conditional on those inputs; not whole-object or runtime behavior equivalence",
        "output_projection": {"source_object_vptr": "0x00B9BC40", "target_object_vptr": "0x00B99EB8",
                              "flag_byte_offset": 0x0C, "scale_float_offset": 4,
                              "scale_divisor_sites": {"source": "005b7dc9", "target": "005b20e9"},
                              "secondary_float_offset": 8},
        "global_class38_mapping_approved": False,
        "whole_object_behavior_equivalence": False,
        "vptr_behavior_unproved": {"source": "0x00B9BC40", "target": "0x00B99EB8"},
    }


def _replacement_consumer_evidence(root: Path, results_root: Path) -> dict:
    """Validate the paired positional signed-context Ammo replacement helpers.

    This proves the helper's conditional +0x5C/+0x60/+0x64 rule only. It does
    not prove that either primary-cache initializer calls the helper.
    """
    root = root.resolve()
    results_root = results_root.resolve()
    specs = {
        "source": {
            "side": "cmbs", "program": SOURCE_PROGRAM, "task_prefix": "source",
            "entry": "005c50f0", "row_base": SOURCE_BASE, "domain_cap": 0x23A,
            "field_displacements": {"threshold_a": 0xC0484C, "threshold_b": 0xC04850,
                                    "replacement_child": 0xC04854},
            "instructions": {
                "005c50f2": "MOV EDI,ECX",
                "005c50f4": "MOV EBX,EDX",
                "005c50fd": "MOV ESI,dword ptr [ESP + 0x10]",
                "005c50f6": "MOV EAX,dword ptr [EDI]",
                "005c50f8": "TEST EAX,EAX", "005c50fa": "JS 0x005c5132",
                "005c5101": "CMP EAX,0x23a", "005c5106": "JNC 0x005c5131",
                "005c5108": "IMUL EDX,EAX,0x6c",
                "005c510b": "MOV EAX,dword ptr [EDX + 0xc04854]",
                "005c5111": "TEST EAX,EAX", "005c5113": "JLE 0x005c5131",
                "005c5115": "MOV ECX,dword ptr [EDX + 0xc04850]",
                "005c511b": "TEST ECX,ECX", "005c511d": "JLE 0x005c5131",
                "005c511f": "CMP ESI,ECX", "005c5121": "JL 0x005c512d",
                "005c5123": "JNZ 0x005c5131",
                "005c5125": "CMP EBX,dword ptr [EDX + 0xc0484c]",
                "005c512b": "JGE 0x005c5131", "005c512d": "MOV dword ptr [EDI],EAX",
                "005c512f": "JMP 0x005c5101"},
            "field_loads": {"threshold_a": "005c5125", "threshold_b": "005c5115",
                             "replacement_child": "005c510b"}},
        "target": {
            "side": "cmsf2", "program": HOST_PROGRAM, "task_prefix": "host",
            "entry": "005bed70", "row_base": HOST_BASE, "domain_cap": 0x251,
            "field_displacements": {"threshold_a": 0xC0299C, "threshold_b": 0xC029A0,
                                    "replacement_child": 0xC029A4},
            "instructions": {
                "005bed72": "MOV EDI,ECX",
                "005bed74": "MOV EBX,EDX",
                "005bed7d": "MOV ESI,dword ptr [ESP + 0x10]",
                "005bed76": "MOV EAX,dword ptr [EDI]",
                "005bed78": "TEST EAX,EAX", "005bed7a": "JS 0x005bedb2",
                "005bed81": "CMP EAX,0x251", "005bed86": "JNC 0x005bedb1",
                "005bed88": "IMUL EDX,EAX,0x6c",
                "005bed8b": "MOV EAX,dword ptr [EDX + 0xc029a4]",
                "005bed91": "TEST EAX,EAX", "005bed93": "JLE 0x005bedb1",
                "005bed95": "MOV ECX,dword ptr [EDX + 0xc029a0]",
                "005bed9b": "TEST ECX,ECX", "005bed9d": "JLE 0x005bedb1",
                "005bed9f": "CMP ESI,ECX", "005beda1": "JL 0x005bedad",
                "005beda3": "JNZ 0x005bedb1",
                "005beda5": "CMP EBX,dword ptr [EDX + 0xc0299c]",
                "005bedab": "JGE 0x005bedb1", "005bedad": "MOV dword ptr [EDI],EAX",
                "005bedaf": "JMP 0x005bed81"},
            "field_loads": {"threshold_a": "005beda5", "threshold_b": "005bed95",
                             "replacement_child": "005bed8b"}},
    }
    evidence = {}
    for role, spec in specs.items():
        task_id = f"{spec['task_prefix']}-ammo-replacement-function"
        task_path = results_root / spec["side"] / "tasks" / f"{task_id}.json"
        task = _read(task_path)
        if (task.get("kind") != "function" or task.get("status") != "captured"
                or task.get("program", "").lstrip("/") != spec["program"].lstrip("/")
                or task.get("entry") != spec["entry"] or task.get("completeness") != "complete"):
            raise ValueError(f"{role}: incomplete replacement helper task result: {task_path}")
        function_path = (task_path.parent.parent / task["details_ref"]).resolve()
        if root not in function_path.parents:
            raise ValueError(f"{role}: replacement helper details ref escapes repository: {task_path}")
        _, function = _native_function(function_path, spec["program"], spec["entry"])
        listing = function.get("listing", [])
        listing_map = {item.get("address", "").lower(): item.get("text") for item in listing}
        if function.get("listing_instruction_count") != 29 or len(listing) != 29:
            raise ValueError(f"{role}: replacement helper Listing is not the captured 29 instructions")
        if any(listing_map.get(address) != text for address, text in spec["instructions"].items()):
            raise ValueError(f"{role}: replacement helper field/control-flow Listing changed")
        for field, displacement in spec["field_displacements"].items():
            if displacement - spec["row_base"] != {"threshold_a": 0x5C, "threshold_b": 0x60,
                                                     "replacement_child": 0x64}[field]:
                raise ValueError(f"{role}: replacement helper field displacement does not match Ammo row geometry")

        cfg_id = f"{spec['task_prefix']}-ammo-replacement-cfg"
        cfg_path = results_root / spec["side"] / "tasks" / f"{cfg_id}.json"
        cfg_task = _read(cfg_path)
        cfg = cfg_task.get("listing_cfg", {})
        if (cfg_task.get("kind") != "listing_cfg" or cfg_task.get("status") != "captured"
                or cfg_task.get("program", "").lstrip("/") != spec["program"].lstrip("/")
                or cfg_task.get("completeness") != "complete"
                or cfg.get("entry_address") != spec["entry"]
                or cfg.get("entry_function_status") != "defined_at_exact_entry"
                or cfg.get("blocks_captured") != 11 or cfg.get("instructions_captured") != 29
                or cfg.get("traversal_truncated") is not False
                or cfg.get("global_stop_reason") != "worklist_exhausted"
                or len(cfg.get("blocks", [])) != 11):
            raise ValueError(f"{role}: replacement helper CFG is incomplete: {cfg_path}")
        cfg_instructions = {}
        for block in cfg["blocks"]:
            if block.get("status") not in ("captured", "joined_existing_block", "overlap_detected"):
                raise ValueError(f"{role}: invalid CFG block status in {cfg_path}")
            for item in block.get("instructions", []):
                address = item.get("address", "").lower()
                width = item.get("length_bytes")
                raw_hex = item.get("instruction_bytes_hex", "")
                try:
                    raw_bytes = bytes.fromhex(raw_hex)
                except ValueError as error:
                    raise ValueError(f"{role}: malformed instruction bytes at {address}") from error
                if (not address or not isinstance(width, int) or isinstance(width, bool) or width <= 0
                        or item.get("instruction_bytes_status") != "complete"
                        or item.get("instruction_bytes_read") != width or len(raw_bytes) != width
                        or address in cfg_instructions):
                    raise ValueError(f"{role}: invalid or duplicate CFG instruction evidence at {address}")
                if listing_map.get(address) != item.get("text"):
                    raise ValueError(f"{role}: CFG instruction does not match full Listing at {address}")
                cfg_instructions[address] = item
        if set(cfg_instructions) != set(listing_map):
            raise ValueError(f"{role}: CFG/full Listing instruction coverage differs")
        evidence[role] = {
            "helper_function_ref": str(function_path.relative_to(root)).replace("\\", "/") + "#/function/listing",
            "helper_task_ref": str(task_path.relative_to(root)).replace("\\", "/"),
            "cfg_ref": str(cfg_path.relative_to(root)).replace("\\", "/") + "#/listing_cfg",
            "entry": spec["entry"], "listing_instructions": 29, "cfg_blocks": 11,
            "cfg_instructions": 29, "cfg_traversal_truncated": False,
            "ammo_row_stride_bytes": 0x6C, "ammo_table_index_cap_exclusive": spec["domain_cap"],
            "ammo_table_index_domain": [0, spec["domain_cap"] - 1],
            "field_load_sites": spec["field_loads"],
            "field_offsets_bytes": {"threshold_a": 0x5C, "threshold_b": 0x60, "replacement_child": 0x64},
            "exact_listing_checks": spec["instructions"],
        }
    if evidence["source"]["field_offsets_bytes"] != evidence["target"]["field_offsets_bytes"]:
        raise ValueError("Source/host replacement helper Ammo field offsets differ")
    return {
        "scope": "paired source/host positional signed-context replacement helper only; each conditional edge comparison requires the same signed context_A and context_B inputs on both sides; does not prove a primary-cache caller path or global Ammo mapping",
        "argument_semantics": "param_2 and param_3 are positional signed context inputs; no calendar-label inference",
        "same_input_condition": "conditional source/host helper equivalence requires identical signed context_A and context_B input values; this is not evidence that runtime callers supply equal values",
        "conditional_rule": "The current Ammo index must be nonnegative and below the title-specific row cap. The replacement child ID and +0x60 threshold must be positive signed values. Replace the current index with +0x64 when context_B < threshold_B, or when context_B == threshold_B and context_A < threshold_A; otherwise stop.",
        "source": evidence["source"], "target": evidence["target"],
    }


def _replacement_payload_matches(source_raw: bytes, host_raw: bytes,
                                 name_evidence: dict | None,
                                 override_evidence: dict | None) -> tuple[bool, bool]:
    """Compare every row byte except ordinal, evidenced Name indices, and +0x64 edge."""
    override_name = bool(
        override_evidence is not None
        and _u32(source_raw, 4) == 0 and _u32(host_raw, 4) == 0
        and _u32(source_raw, 8) == 0 and _u32(host_raw, 8) == 0
        and 0 < _u32(source_raw, 0xC) <= 0x7FFFFFFF
        and 0 < _u32(host_raw, 0xC) <= 0x7FFFFFFF
        and _u32(source_raw, 0x30) == _u32(host_raw, 0x30) != 4)
    ignored = set(range(0x64, 0x68))
    if name_evidence is not None:
        ignored.update(range(4, 8))
    if override_name:
        ignored.update(range(0xC, 0x10))
    equal = all(source_raw[offset] == host_raw[offset]
                for offset in range(4, len(source_raw)) if offset not in ignored)
    return equal, override_name


def _primary_effect_consumer_scope(root: Path) -> dict:
    """Validate only the captured primary Ammo -> effect-consumer projection."""
    reads_by_side = {}
    for side, spec in PRIMARY_EFFECT_READS.items():
        title_side = "cmbs" if side == "source" else "cmsf2"
        label = "source" if side == "source" else "host"
        capture_path = root / EFFECT_CONSUMER_FUNCTIONS / title_side / "functions" / f"{spec['function_entry']}_full-v1.json"
        _, function = _native_function(capture_path, spec["program"], spec["function_entry"])
        decomp = function["decompiled_code"]
        if any(fragment not in decomp for fragment in spec["effect_index_chain"]):
            raise ValueError(f"{side}: nested effect index/stride dataflow changed")

        ref_path = root / EFFECT_CONSUMER_REFS / title_side / "tasks" / f"{label}-effect-origin-surrounding-refs.json"
        refs_doc = _read(ref_path)
        refs = refs_doc.get("references", {})
        if (refs_doc.get("program", "").lstrip("/") != spec["program"].lstrip("/")
                or refs_doc.get("status") != "captured" or refs_doc.get("completeness") != "complete"
                or int(refs_doc.get("span_base", "0"), 16) != spec["span_base"] - 4
                or refs_doc.get("span_bytes") != 292
                or int(refs.get("base", "0"), 16) != spec["span_base"] - 4
                or refs.get("span_bytes") != 292 or refs.get("unparsed_operand_count") != 0
                or refs.get("references_capped") is not False):
            raise ValueError(f"{side}: incomplete effect consumer reference capture")
        all_refs = refs.get("items", [])
        actual_refs = [row for row in all_refs if row.get("containing_function_entry") == spec["function_entry"]]
        if len(actual_refs) != len(spec["reads"]):
            raise ValueError(f"{side}: unexpected number of effect consumer references")
        reads = []
        for address, (expected_target, expected_instruction) in spec["reads"].items():
            matches = [row for row in actual_refs if row.get("from") == address]
            if (len(matches) != 1 or int(matches[0].get("target", "0"), 16) != expected_target
                    or matches[0].get("instruction") != expected_instruction
                    or matches[0].get("reference_type") != "DATA"):
                raise ValueError(f"{side}: effect consumer read changed at {address}")
            offset = expected_target - spec["span_base"]
            opcode = expected_instruction.split(" ", 1)[0]
            if offset not in EFFECT_OFFSETS or opcode not in {"DIVSS", "MULSS", "MOVSS"}:
                raise ValueError(f"{side}: unreviewed effect consumer field at {address}")
            reads.append({"instruction_address": address, "target_address": f"0x{expected_target:08X}",
                          "record_offset_bytes": offset, "opcode": opcode, "access_width_bytes": 4,
                          "instruction": expected_instruction})
        offsets = sorted({row["record_offset_bytes"] for row in reads})
        if offsets != list(EFFECT_OFFSETS):
            raise ValueError(f"{side}: effect consumer projection offsets changed")

        # Independently require the first-window batch capture to agree with the
        # complete surrounding-span inventory; it is not used to infer a row origin.
        first_path = root / ".tmp/toolchain-batch30-ammo-effect-origin/results" / title_side / "tasks" / f"{label}-ammo-effect-view-first-window-refs.json"
        first_doc = _read(first_path)
        first_refs = first_doc.get("references", {})
        first_items = [row for row in first_refs.get("items", [])
                       if row.get("containing_function_entry") == spec["function_entry"]]
        if (first_doc.get("status") != "captured" or first_doc.get("completeness") != "complete"
                or int(first_doc.get("span_base", "0"), 16) != spec["span_base"]
                or first_doc.get("span_bytes") != 32 or len(first_items) != len(spec["reads"])):
            raise ValueError(f"{side}: first-window effect reference capture is incomplete")
        first_signatures = {(row.get("from"), row.get("target"), row.get("instruction")) for row in first_items}
        if first_signatures != {(row["from"], row["target"], row["instruction"]) for row in actual_refs}:
            raise ValueError(f"{side}: batch30 and batch31 consumer references disagree")

        cache_entry = spec["cache_caller_entry"]
        cache_path = root / CACHE_CALLER_FUNCTIONS / title_side / "functions" / f"{cache_entry}_full-v1.json"
        _, cache_function = _native_function(cache_path, spec["program"], cache_entry)
        cache_decomp = cache_function["decompiled_code"]
        if spec["cache_call"] not in cache_decomp or spec["cache_descriptor_flow"] not in cache_decomp:
            raise ValueError(f"{side}: primary cache caller no longer passes indexed Ammo row/descriptor")
        cache_calls = [item for item in cache_function["listing"]
                       if (item.get("text") == f"CALL 0x{int(spec['cache_function'], 16):08x}"
                           and item.get("address"))]
        if not cache_calls:
            raise ValueError(f"{side}: primary cache caller listing lacks effect consumer call")
        reads_by_side[side] = {
            "consumer_function_entry": spec["function_entry"],
            "consumer_function_ref": str(capture_path.relative_to(root)),
            "consumer_ref_capture": str(ref_path.relative_to(root)),
            "first_window_ref_capture": str(first_path.relative_to(root)),
            "consumer_reference_count": len(reads), "distinct_read_offsets_bytes": offsets,
            "reads": sorted(reads, key=lambda row: (row["record_offset_bytes"], row["instruction_address"])),
            "effect_index_stride_expression": spec["effect_index_chain"][1],
            "effect_index_dataflow_evidence": list(spec["effect_index_chain"]),
            "cache_caller_entry": cache_entry,
            "cache_caller_function_ref": str(cache_path.relative_to(root)),
            "primary_ammo_to_descriptor_flow": spec["cache_descriptor_flow"],
            "cache_caller_effect_call": spec["cache_call"],
        }

    ballistic_evidence = {}
    for side, title_side, label, program, entry, input_name, input_address, factory_entry, factory_sites, consumer_sites, datafrag in (
            ("source", "cmbs", "source", SOURCE_PROGRAM, "0066fbc0", "source-ballistic-25-sample-input.json", 0x00B5FED0,
             "005b7d50", {"005b7f70": "PUSH 0x19", "005b7f6b": "PUSH 0xb5fed0", "005b7f9e": "CALL 0x0066fbc0"},
             {"0066fc61": "MOV ECX,dword ptr [EBP + 0x20]", "0066fc76": "MOVSS XMM0,dword ptr [ECX + EAX*0x4]",
              "0066fc49": "CMP dword ptr [EBP + 0x1c],EAX"},
             "local_3c = *(float *)(param_9 + local_1c * 4)"),
            ("target", "cmsf2", "host", HOST_PROGRAM, "00668040", "host-ballistic-25-sample-input.json", 0x00B238B0,
             "005b2070", {"005b2290": "PUSH 0x19", "005b228b": "PUSH 0xb238b0", "005b22be": "CALL 0x00668040"},
             {"006680e1": "MOV ECX,dword ptr [EBP + 0x20]", "006680f6": "MOVSS XMM0,dword ptr [ECX + EAX*0x4]",
              "006680c9": "CMP dword ptr [EBP + 0x1c],EAX"},
             "local_3c = *(float *)(param_9 + local_1c * 4)")):
        factory_path = root / PRIMARY_FACTORY_RESULTS / title_side / "functions" / f"{factory_entry}_full-v1.json"
        _, factory_fn = _native_function(factory_path, program, factory_entry)
        factory_listing = {item["address"]: item["text"] for item in factory_fn["listing"]}
        if any(factory_listing.get(address) != text for address, text in factory_sites.items()):
            raise ValueError(f"{side}: primary factory sample pointer/count callsite changed")

        ball_path = root / BALLISTIC_RESULTS / title_side / "functions" / f"{entry}_full-v1.json"
        _, ball_fn = _native_function(ball_path, program, entry)
        ball_listing = {item["address"]: item["text"] for item in ball_fn["listing"]}
        if (any(ball_listing.get(address) != text for address, text in consumer_sites.items())
                or datafrag not in ball_fn["decompiled_code"]
                or "local_1c < param_8" not in ball_fn["decompiled_code"]):
            raise ValueError(f"{side}: ballistic consumer no longer reads count-limited DWORD samples")

        input_path = root / BALLISTIC_RESULTS / title_side / "tasks" / input_name
        input_doc = _read(input_path)
        raw = bytes.fromhex(input_doc.get("raw_hex", ""))
        if (input_doc.get("program", "").lstrip("/") != program.lstrip("/")
                or input_doc.get("status") != "captured" or input_doc.get("read_status") != "complete"
                or int(input_doc.get("address", "0"), 16) != input_address
                or input_doc.get("read_length_bytes") != 100 or input_doc.get("bytes_read") != 100
                or len(raw) != 100):
            raise ValueError(f"{side}: ballistic sample input exact read is incomplete")
        ballistic_evidence[side] = {"factory_entry": factory_entry, "factory_function_ref": str(factory_path.relative_to(root)),
                                    "factory_call_sites": factory_sites, "ballistic_consumer_entry": entry,
                                    "ballistic_consumer_function_ref": str(ball_path.relative_to(root)),
                                    "ballistic_input_pointer_address": f"0x{input_address:08X}",
                                    "sample_count": 25, "sample_width_bytes": 4, "sample_window_bytes": 100,
                                    "sample_input_ref": str(input_path.relative_to(root)), "sample_raw_hex": raw.hex()}
    if ballistic_evidence["source"]["sample_raw_hex"] != ballistic_evidence["target"]["sample_raw_hex"]:
        raise ValueError("Source and host ballistic 25-sample input bytes differ")
    for side in ballistic_evidence:
        ballistic_evidence[side]["all_25_sample_dwords_equal_cross_title"] = True

    return {
        "scope": "primary ballistic-cache effect-consumer projection only; not a global effect or physical descriptor equivalence",
        "source_effect_consumer": reads_by_side["source"], "target_effect_consumer": reads_by_side["target"],
        "compared_effect_offsets_bytes": list(EFFECT_OFFSETS), "effect_field_width_bytes": 4,
        "ignored_effect_view_tail_offset_bytes": 0x1C, "ignored_effect_view_tail_width_bytes": 4,
        "ignored_tail_reason": "No +0x1C effect read in the paired full consumer functions; target address is independently passed as ballistic sample[0].",
        "ballistic_sample_inputs": ballistic_evidence,
        "whole_ballistic_formula_or_output_equivalence_claimed": False,
    }


def _capture_by_id(doc: dict, section_name: str, row_id: int, stride: int, title: str) -> tuple[dict, int, bytes]:
    section = doc.get(section_name)
    if section_name == "rows":
        rows, base, actual_stride = section, int(doc["descriptor_base"], 16), doc.get("descriptor_stride")
    else:
        if not isinstance(section, dict):
            raise ValueError(f"{title}: missing {section_name} capture")
        rows, base, actual_stride = section.get("rows"), int(section.get("base", "0"), 16), section.get("stride")
    if actual_stride != stride or not isinstance(rows, list):
        raise ValueError(f"{title}: unexpected {section_name} span")
    found = [(i, row) for i, row in enumerate(rows) if isinstance(row, dict) and row.get("id") == row_id]
    if len(found) != 1:
        raise ValueError(f"{title}: {section_name} row {row_id} missing or ambiguous")
    position, row = found[0]
    raw = bytes.fromhex(row.get("raw_hex", ""))
    if len(raw) != stride or int(row.get("address", "0"), 16) != base + row_id * stride:
        raise ValueError(f"{title}: {section_name} row {row_id} address/width mismatch")
    return row, position, raw


def _descriptor_binding_with_primary_effect_scope(root: Path, descriptor_id: int, effect_scope: dict,
                                                  descriptor_label_evidence: dict | None = None) -> dict:
    try:
        evidence = _descriptor_binding_evidence(root, descriptor_id, require_default_nested=False)
    except ValueError as error:
        message = str(error)
        if (not message.startswith(f"descriptor {descriptor_id}: nested effect view ")
                or not message.endswith(" differs")):
            raise
        # Narrowly reconstruct the same descriptor/name/subview checks. Only the
        # final DWORD of an otherwise identical nested effect may use the proven
        # primary-cache projection; the raw physical descriptor gate ran earlier.
        src_path = root / SOURCE_DESCRIPTOR_CAPTURE.relative_to(ROOT)
        host_path = root / HOST_DESCRIPTOR_CAPTURE.relative_to(ROOT)
        src_doc, host_doc = _read(src_path), _read(host_path)
        for doc, title, program in ((src_doc, "CMBS", SOURCE_PROGRAM), (host_doc, "CMSF2", HOST_PROGRAM)):
            if (doc.get("schema") != "aio.ammo.descriptor-consumer-capture.wave32.v1"
                    or doc.get("title") != title or doc.get("program") != program
                    or doc.get("descriptor_stride") != 0x4C):
                raise ValueError(f"{title}: descriptor capture changed")
        src_row, src_pos, src_raw = _capture_by_id(src_doc, "rows", descriptor_id, 0x4C, "CMBS")
        host_row, host_pos, host_raw = _capture_by_id(host_doc, "rows", descriptor_id, 0x4C, "CMSF2")
        src_nested, host_nested = src_row.get("nested_view_index"), host_row.get("nested_view_index")
        if (type(src_nested) is not int or src_nested != host_nested or _u32(src_raw, 0) != src_nested
                or _u32(host_raw, 0) != host_nested
                or src_raw[:0x40] != host_raw[:0x40] or src_raw[0x44:] != host_raw[0x44:]):
            raise ValueError(f"descriptor {descriptor_id}: non-Name consumer window differs")
        src_sub, src_sub_pos, src_sub_raw = _capture_by_id(src_doc, "nested_subview", src_nested, 0x18, "CMBS")
        host_sub, host_sub_pos, host_sub_raw = _capture_by_id(host_doc, "nested_subview", host_nested, 0x18, "CMSF2")
        effect_id = src_sub.get("nested_effect_index")
        if (src_sub_raw != host_sub_raw or type(effect_id) is not int or effect_id != host_sub.get("nested_effect_index")
                or effect_id != _u32(src_sub_raw, 8) or effect_id != _u32(host_sub_raw, 8)):
            raise ValueError(f"descriptor {descriptor_id}: nested subview differs")
        src_effect, src_effect_pos, src_effect_raw = _capture_by_id(src_doc, "nested_effect_view", effect_id, 0x20, "CMBS")
        host_effect, host_effect_pos, host_effect_raw = _capture_by_id(host_doc, "nested_effect_view", effect_id, 0x20, "CMSF2")
        if (src_effect_raw[:0x1C] != host_effect_raw[:0x1C]
                or src_effect_raw[0x1C:] == host_effect_raw[0x1C:]
                or effect_scope.get("ignored_effect_view_tail_offset_bytes") != 0x1C
                or effect_scope.get("compared_effect_offsets_bytes") != list(EFFECT_OFFSETS)):
            raise ValueError(f"descriptor {descriptor_id}: nested effect mismatch is outside the scoped tail exception")
        src_name_id, host_name_id = _u32(src_raw, 0x40), _u32(host_raw, 0x40)
        src_name, src_name_pos = _dictionary_entry(root, ROOT / "db/dictionaries/cmbs_names.json", src_name_id, "CMBS")
        host_name, host_name_pos = _dictionary_entry(root, ROOT / "db/dictionaries/cmsf2_names.json", host_name_id, "CMSF2")
        name_equal = (src_name.get("text") == host_name.get("text")
                      and src_name.get("translations", {}) == host_name.get("translations", {}))
        if not name_equal:
            raise ValueError(f"descriptor {descriptor_id}: Name translation differs")
        evidence = {
            "source_descriptor_id": descriptor_id, "target_descriptor_id": descriptor_id,
            "source_consumer_window_address": src_row["address"], "target_consumer_window_address": host_row["address"],
            "consumer_window_bytes": 0x4C,
            "source_descriptor_capture_ref": f"{SOURCE_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/rows/{src_pos}",
            "target_descriptor_capture_ref": f"{HOST_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/rows/{host_pos}",
            "nested_subview_index": src_nested, "nested_subview_bytes": 0x18,
            "source_nested_subview_ref": f"{SOURCE_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/nested_subview/rows/{src_sub_pos}",
            "target_nested_subview_ref": f"{HOST_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/nested_subview/rows/{host_sub_pos}",
            "nested_effect_index": effect_id, "nested_effect_bytes": 0x20,
            "source_nested_effect_ref": f"{SOURCE_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/nested_effect_view/rows/{src_effect_pos}",
            "target_nested_effect_ref": f"{HOST_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/nested_effect_view/rows/{host_effect_pos}",
            "source_name_index": src_name_id, "target_name_index": host_name_id,
            "source_name_ref": f"db/dictionaries/cmbs_names.json#/{src_name_pos}",
            "target_name_ref": f"db/dictionaries/cmsf2_names.json#/{host_name_pos}",
            "source_name_text": src_name.get("text"), "target_name_text": host_name.get("text"),
            "translations_equal": True, "native_name_equal": True,
            "consumer_window_equal_except_local_name_index": True,
            "nested_subview_equal": True, "nested_effect_equal": False,
            "nested_effect_equal_on_primary_consumer_offsets": True,
            "source_nested_effect_address": src_effect["address"], "target_nested_effect_address": host_effect["address"],
            "source_effect_tail_raw_hex": src_effect_raw[0x1C:].hex(),
            "target_effect_tail_raw_hex": host_effect_raw[0x1C:].hex(),
        }
    if "source_effect_tail_raw_hex" not in evidence:
        src_doc = _read(root / SOURCE_DESCRIPTOR_CAPTURE.relative_to(ROOT))
        host_doc = _read(root / HOST_DESCRIPTOR_CAPTURE.relative_to(ROOT))
        effect_id = evidence["nested_effect_index"]
        src_effect, _, src_effect_raw = _capture_by_id(src_doc, "nested_effect_view", effect_id, 0x20, "CMBS")
        host_effect, _, host_effect_raw = _capture_by_id(host_doc, "nested_effect_view", effect_id, 0x20, "CMSF2")
        evidence["source_effect_tail_raw_hex"] = src_effect_raw[0x1C:].hex()
        evidence["target_effect_tail_raw_hex"] = host_effect_raw[0x1C:].hex()
        evidence["nested_effect_equal_on_primary_consumer_offsets"] = src_effect_raw[:0x1C] == host_effect_raw[:0x1C]
    evidence["primary_effect_consumer_projection_scope"] = effect_scope["scope"]
    evidence["primary_effect_consumer_read_offsets_bytes"] = list(EFFECT_OFFSETS)
    evidence["ignored_effect_view_tail_offset_bytes"] = 0x1C
    evidence["ignored_effect_view_tail_raw_hex"] = {
        "source": evidence["source_effect_tail_raw_hex"], "target": evidence["target_effect_tail_raw_hex"]}
    if not evidence["native_name_equal"]:
        if (descriptor_label_evidence is None
                or not evidence.get("consumer_window_equal_except_local_name_index")
                or not evidence.get("nested_subview_equal")
                or not evidence.get("nested_effect_equal")):
            raise ValueError(f"descriptor {descriptor_id}: differing Name lacks exact primary-cache label scope")
        source_name, _ = _dictionary_entry(
            root, ROOT / "db/dictionaries/cmbs_names.json", evidence["source_name_index"], "CMBS")
        target_name, _ = _dictionary_entry(
            root, ROOT / "db/dictionaries/cmsf2_names.json", evidence["target_name_index"], "CMSF2")
        evidence["descriptor_label_difference"] = {
            "source_index": evidence["source_name_index"],
            "target_index": evidence["target_name_index"],
            "source_text": source_name.get("text"),
            "target_text": target_name.get("text"),
            "source_translations": source_name.get("translations", {}),
            "target_translations": target_name.get("translations", {}),
            "source_dictionary_ref": evidence["source_name_ref"],
            "target_dictionary_ref": evidence["target_name_ref"],
            "native_name_mapping_applied": False,
            "primary_cache_label_scope": descriptor_label_evidence["scope"],
            "consumer_evidence_refs": descriptor_label_evidence["primary_cache_flow_refs"],
        }
    return evidence


def _descriptor_label_cache_evidence(root: Path, results_root: Path,
                                     effect_scope: dict) -> dict:
    """Collect candidate-only Listing observations; this is not typed pointer def-use proof."""
    specs = (
        ("source", "cmbs", SOURCE_PROGRAM, "00671180", "0067119e", "006711bd", "006711e4",
         "0067180c", "0067182b",
         "MOV EDI,ECX", "MOV EAX,dword ptr [EDI + 0x4]", "MOV ESI,dword ptr [EDI + 0x8]",
         {"004e8310", "0099fb22", "00671180"}),
        ("target", "cmsf2", HOST_PROGRAM, "00669600", "0066961e", "0066963d", "00669664",
         "00669c8c", "00669cab",
         "MOV EDI,ECX", "MOV EAX,dword ptr [EDI + 0x4]", "MOV ESI,dword ptr [EDI + 0x8]",
         {"004e82e0", "00997282", "00669600"}),
    )
    captures = {}
    for side, folder, program, entry, this_site, field4_site, field8_site, recursive_this_site, recursive_call_site, this_text, field4_text, field8_text, targets in specs:
        path = results_root / folder / "functions" / f"{entry}_full-v1.json"
        doc = _read(path)
        function = doc.get("function", {})
        listing = function.get("listing", [])
        instructions = {item.get("address"): item.get("text") for item in listing if isinstance(item, dict)}
        calls = {text.split("0x", 1)[1] for text in instructions.values()
                 if isinstance(text, str) and text.startswith("CALL 0x")}
        descriptor_reads = [(address, text) for address, text in instructions.items()
                            if isinstance(text, str) and "[EDI " in text]
        if (doc.get("schema") != "native-evidence-function-v1"
                or doc.get("program", "").lstrip("/") != program.lstrip("/")
                or doc.get("requested_entry") != entry
                or function.get("status") != "captured" or function.get("entry") != entry
                or function.get("decompile_completed") is not True
                or function.get("listing_truncated") is not False
                or function.get("caller_capture_capped") is not False
                or function.get("listing_instruction_count") != 358 or len(listing) != 358
                or instructions.get(this_site) != this_text
                or instructions.get(field4_site) != field4_text
                or instructions.get(field8_site) != field8_text
                or sorted(descriptor_reads) != sorted([(field4_site, field4_text), (field8_site, field8_text)])
                or calls != targets
                or instructions.get(recursive_this_site) != "MOV ECX,EDI"
                or instructions.get(recursive_call_site) != f"CALL 0x{entry}"
                or sum(text == "MOV ECX,EDI" for text in instructions.values()) != 1
                or sum(text == "PUSH EDI" for text in instructions.values()) != 1
                or any(isinstance(text, str) and text.endswith(",EDI") and "[" in text
                       for text in instructions.values())):
            raise ValueError(f"{side}: incomplete or changed primary-cache descriptor leaf capture")
        captures[side] = {
            "program": program,
            "function_entry": entry,
            "function_ref": str(path.relative_to(root)) if path.is_relative_to(root) else str(path),
            "instruction_count": len(listing),
            "listing_truncated": False,
            "descriptor_this_register_copy": {"instruction_address": this_site, "instruction": this_text},
            "descriptor_reads": [
                {"instruction_address": field4_site, "offset_bytes": 4, "width_bytes": 4,
                 "instruction": field4_text},
                {"instruction_address": field8_site, "offset_bytes": 8, "width_bytes": 4,
                 "instruction": field8_text},
            ],
            "recursive_self_call_preserves_descriptor_pointer": {
                "this_setup_site": recursive_this_site,
                "this_setup_instruction": instructions[recursive_this_site],
                "call_site": recursive_call_site,
                "call_instruction": instructions[recursive_call_site],
                "recurses_into_same_captured_function": True,
            },
            "all_direct_call_targets": sorted(calls),
            "descriptor_pointer_forwarded_to_nonrecursive_callees": None,
        }
    effect_descriptors = {}
    for side, title_side, entry, helper_entry, set_site, call_site in (
            ("source", "cmbs", "00671920", "00671180", "0067263e", "0067266b"),
            ("target", "cmsf2", "00669da0", "00669600", "0066aabe", "0066aaeb")):
        function_ref = effect_scope[f"{side}_effect_consumer"]["consumer_function_ref"]
        path = root / function_ref
        doc, function = _native_function(path, SOURCE_PROGRAM if side == "source" else HOST_PROGRAM, entry)
        listing = function.get("listing", [])
        instructions = {item.get("address"): item.get("text") for item in listing if isinstance(item, dict)}
        edi_reads = [(address, text) for address, text in instructions.items()
                     if isinstance(text, str) and "[EDI +" in text]
        if (function.get("listing_truncated") is not False
                or function.get("listing_instruction_count") != 740 or len(listing) != 740
                or instructions.get(set_site) != "MOV ECX,EDI"
                or instructions.get(call_site) != f"CALL 0x{helper_entry}"):
            raise ValueError(f"{side}: effect consumer no longer passes the captured descriptor pointer to the leaf")
        observed_offsets = set()
        for address, text in edi_reads:
            try:
                displacement = text.split("[EDI +", 1)[1].split("]", 1)[0].strip()
                offset = int(displacement, 16)
            except (IndexError, ValueError) as exc:
                raise ValueError(f"{side}: unparsed descriptor-based Listing operand at {address}") from exc
            if offset not in (4, 8, 0x10):
                raise ValueError(f"{side}: descriptor consumer gained an unreviewed EDI offset at {address}")
            observed_offsets.add(offset)
        if observed_offsets != {4, 8, 0x10}:
            raise ValueError(f"{side}: descriptor consumer field inventory changed")
        effect_descriptors[side] = {
            "consumer_function_ref": function_ref,
            "descriptor_pointer_loads": [{"instruction_address": address, "instruction": text}
                                          for address, text in edi_reads],
            "distinct_descriptor_offsets_bytes": sorted(observed_offsets),
            "descriptor_pointer_setup": {"instruction_address": set_site, "instruction": instructions[set_site]},
            "leaf_call": {"instruction_address": call_site, "instruction": instructions[call_site],
                          "target_entry": helper_entry},
        }
    return {
        "scope": "primary ballistic-cache descriptor-label projection only; no global descriptor alias or Name remap",
        "source_leaf": captures["source"],
        "target_leaf": captures["target"],
        "effect_consumer_descriptor_flow": effect_descriptors,
        "primary_cache_flow_refs": {
            "source_cache_caller": effect_scope["source_effect_consumer"]["cache_caller_function_ref"],
            "target_cache_caller": effect_scope["target_effect_consumer"]["cache_caller_function_ref"],
            "source_effect_consumer": effect_scope["source_effect_consumer"]["consumer_function_ref"],
            "target_effect_consumer": effect_scope["target_effect_consumer"]["consumer_function_ref"],
        },
        "ignored_descriptor_name_offset_bytes": 0x44,
        "pointer_def_use_complete": False,
        "descriptor_name_is_not_read_on_captured_primary_cache_path": None,
        "other_descriptor_fields_and_full_nested_views_must_match": True,
        "whole_engine_name_independence_claimed": False,
    }


def consumer_rule(caller_root: Path, factory_root: Path, operands_root: Path, root: Path = ROOT) -> dict:
    evidence = {}
    for role, side, label, program, factory_entry in (
            ("source", "cmbs", "source", "cmbs_unpacked.exe", "005b7d50"),
            ("target", "cmsf2", "host", "CM Shock Force 2.exe", "005b2070")):
        caller_path = caller_root / f"{label}-primary-lookup-listing.json"
        caller = _read(caller_path)["response"]
        if caller.get("program", "").lstrip("/") != program:
            raise ValueError("Primary initializer program mismatch")
        instructions = {item["address"]: item["instruction"] for item in caller["instructions"]}
        for address, text in CALLER_WITNESSES[role].items():
            if instructions[address] != text:
                raise ValueError(f"Primary ballistic slot pipeline changed at {address}")
        factory, factory_path = _function(factory_root, side, f"{label}-primary-ammo-factory")
        model, model_path = _function(operands_root, side, f"{label}-ammo-model-constructor")
        if factory.get("program") != program or factory["requested_entry"] != factory_entry or model.get("program") != program:
            raise ValueError("Ballistic factory/model capture program mismatch")
        model_instructions = {item["address"]: item["text"] for item in model["function"]["listing"]}
        zero_guards = ({"005bb362": "MOV EAX,dword ptr [EAX + 0xc04844]", "005bb368": "TEST EAX,EAX",
                        "005bb36a": "JZ 0x005bb488"} if role == "source" else
                       {"005b51d2": "MOV EAX,dword ptr [EAX + 0xc02994]", "005b51d8": "TEST EAX,EAX",
                        "005b51da": "JZ 0x005b52f8"})
        for address, text in zero_guards.items():
            if model_instructions[address] != text:
                raise ValueError(f"Native zero-model guard changed at {address}")
        constants = {}
        for coefficient in COEFFICIENTS:
            path = operands_root / "results" / side / "tasks" / f"{label}-ballistic-{coefficient}.json"
            capture = _read(path)
            width = 8 if coefficient == "angle-scale" else 4
            if (capture.get("program") != program or capture.get("read_status") != "complete"
                    or capture.get("read_length_bytes") != width or capture.get("bytes_read") != width
                    or len(bytes.fromhex(capture["raw_hex"])) != width):
                raise ValueError(f"Missing exact ballistic coefficient: {path}")
            constants[coefficient] = {"raw_hex": capture["raw_hex"], "address": capture["address"],
                                      "memory_block": capture["memory_block_at_read_start"], "evidence_ref": str(path)}
        evidence[role] = {"program": program, "initializer_evidence_ref": str(caller_path),
                          "factory_entry": factory_entry, "factory_evidence_ref": str(factory_path),
                          "zero_model_guard_evidence_ref": str(model_path), "zero_model_guard_sites": zero_guards,
                          "coefficients": constants}
    if any(evidence["source"]["coefficients"][name]["raw_hex"] != evidence["target"]["coefficients"][name]["raw_hex"]
           for name in COEFFICIENTS):
        raise ValueError("Ballistic coefficient bits differ; scalar identity rule is unavailable")
    effect_scope = _primary_effect_consumer_scope(root)
    return {"slot_base_offset_bytes": 0x24, "slot_stride_bytes": 12, "slot_count": 24,
            "ammo_id_offset_in_slot": 0, "float_parameter_offsets_in_slot": [4, 8],
            "shared_float_offset_bytes": 0x164, "native_product_domain": "ballistic lookup cache, not live Ammo instances",
            "parameter_rule": "slot+4 feeds XMM2; slot+8 and row+0x164 feed the same COMISS/JBE/MINSS selection into XMM0",
            "conditions": "same captured image coefficients and native caller comparison state; mapped Ammo dependencies required before use",
            "effect_consumer_projection": effect_scope,
            **evidence}


def _reuse_catalog(root: Path, used_ids: set[int], effect_scope: dict,
                   name_evidence: dict | None = None,
                   override_evidence: dict | None = None,
                   replacement_evidence: dict | None = None,
                   model_counter_evidence: dict | None = None,
                   ballistic_rule: dict | None = None,
                   descriptor_label_evidence: dict | None = None) -> tuple[list[dict], list[dict], dict]:
    source, source_doc = _capture_rows(root, SOURCE_CAPTURE, title="CMBS", program=SOURCE_PROGRAM, base=SOURCE_BASE, expected_max_id=569)
    target, target_doc = _capture_rows(root, HOST_CAPTURE, title="CMSF2", program=HOST_PROGRAM, base=HOST_BASE, expected_max_id=592)
    _validate_class0_dependency(root)
    model_one = _validate_model_selector_one(root)
    physical_path = root / "db/derived/equipment/ammo_physical_descriptor_plans.json"
    physical_doc = _read(physical_path)
    if physical_doc.get("schema") != "aio.ammo.physical-descriptor-plans.v1":
        raise ValueError("Missing exact physical descriptor evidence")
    physical_rows = {}
    for title, origin in (("CMBS", 0xAF1890), ("CMSF2", 0xADAE00)):
        capture = physical_doc["native_evidence"][title]
        raw = bytes.fromhex(capture["raw_hex"])
        if int(capture["physical_origin"], 16) != origin or len(raw) != 40 * 76:
            raise ValueError("Unexpected physical descriptor record geometry")
        physical_rows[title] = [raw[index * 76:(index + 1) * 76] for index in range(40)]
    host_payloads = defaultdict(list)
    host_override_payloads = defaultdict(list)
    source_keys, host_keys = defaultdict(list), defaultdict(list)
    for row_id, raw in source.items():
        source_keys[int.from_bytes(raw[0x10:0x12], "little")].append(row_id)
    for row_id, raw in target.items():
        host_payloads[(raw[8:] if name_evidence else raw[4:])].append(row_id)
        host_override_payloads[raw[4:0xC] + raw[0x10:]].append(row_id)
        host_keys[int.from_bytes(raw[0x10:0x12], "little")].append(row_id)
    replacement_hosts = {}
    if replacement_evidence is not None:
        source_cap = replacement_evidence["source"]["ammo_table_index_cap_exclusive"]
        host_cap = replacement_evidence["target"]["ammo_table_index_cap_exclusive"]
        for source_id in used_ids:
            raw = source.get(source_id)
            if raw is None:
                continue
            source_child = int.from_bytes(raw[0x64:0x68], "little", signed=True)
            source_threshold_b = int.from_bytes(raw[0x60:0x64], "little", signed=True)
            if (raw[0x58:0x5C] != bytes(4) or source_threshold_b <= 0
                    or source_child <= 0 or source_child >= source_cap):
                continue
            matches = []
            for host_id, host_raw in target.items():
                host_child = int.from_bytes(host_raw[0x64:0x68], "little", signed=True)
                host_threshold_b = int.from_bytes(host_raw[0x60:0x64], "little", signed=True)
                if (host_raw[0x58:0x5C] != bytes(4) or host_threshold_b <= 0
                        or host_child <= 0 or host_child >= host_cap
                        or raw[0x5C:0x64] != host_raw[0x5C:0x64]):
                    continue
                equal_except_edge, override_name = _replacement_payload_matches(
                    raw, host_raw, name_evidence, override_evidence)
                if equal_except_edge and source_child != host_child:
                    matches.append({"target_id": host_id, "override_name": override_name})
            if matches:
                replacement_hosts[source_id] = matches

    # Resolve any in-scope replacement child before its parent. This is a
    # dependency order, not an ID-order assumption; cycles remain unresolved.
    graph = {}
    for source_id, matches in replacement_hosts.items():
        raw = source[source_id]
        direct_candidates = host_payloads[(raw[8:] if name_evidence else raw[4:])]
        if (not direct_candidates and override_evidence is not None
                and _u32(raw, 4) == 0 and _u32(raw, 8) == 0 and _u32(raw, 0xC) > 0):
            direct_candidates = host_override_payloads[raw[4:0xC] + raw[0x10:]]
        if direct_candidates:
            continue
        child_id = int.from_bytes(source[source_id][0x64:0x68], "little", signed=True)
        if child_id in used_ids:
            graph[source_id] = child_id
    visit_state, visit_stack, cycle_ids, resolution_order = {}, [], set(), []

    def visit(source_id: int) -> None:
        state = visit_state.get(source_id, 0)
        if state == 2:
            return
        if state == 1:
            if source_id in visit_stack:
                cycle_ids.update(visit_stack[visit_stack.index(source_id):])
            return
        visit_state[source_id] = 1
        visit_stack.append(source_id)
        child_id = graph.get(source_id)
        if child_id is not None:
            visit(child_id)
        visit_stack.pop()
        visit_state[source_id] = 2
        resolution_order.append(source_id)

    for source_id in sorted(used_ids):
        visit(source_id)

    descriptors, bindings, unresolved = {}, [], []
    binding_by_source = {}
    for source_id in resolution_order:
        if source_id not in source:
            unresolved.append({"source_id": source_id, "reason": "outside_captured_ordinary_Ammo_domain"})
            continue
        raw = source[source_id]
        candidates = host_payloads[(raw[8:] if name_evidence else raw[4:])]
        override_applied = False
        replacement_applied = False
        replacement_edge = None
        model_counter_applied = False
        model_counter_pair = None
        class_secondary_pair = None
        pre_reason = None
        if (not candidates and override_evidence is not None
                and _u32(raw, 4) == 0 and _u32(raw, 8) == 0 and _u32(raw, 0xC) > 0):
            candidates = host_override_payloads[raw[4:0xC] + raw[0x10:]]
            override_applied = bool(candidates)
        if not candidates and replacement_evidence is not None and source_id in replacement_hosts:
            source_child = int.from_bytes(raw[0x64:0x68], "little", signed=True)
            if source_id in cycle_ids:
                pre_reason = "replacement_dependency_cycle_in_primary_scope"
            elif not 0 < source_child < replacement_evidence["source"]["ammo_table_index_cap_exclusive"]:
                pre_reason = "replacement_child_outside_captured_source_Ammo_domain"
            elif source_child not in binding_by_source:
                pre_reason = "replacement_child_not_already_bound_in_same_primary_scope"
            else:
                child_index, child_binding = binding_by_source[source_child]
                target_child = child_binding["target_id"]
                matches = [item for item in replacement_hosts[source_id]
                           if item["target_id"] in target
                           and int.from_bytes(target[item["target_id"]][0x64:0x68], "little", signed=True)
                           == target_child]
                if len(matches) == 1:
                    candidates = [matches[0]["target_id"]]
                    override_applied = matches[0]["override_name"]
                    replacement_applied = True
                    replacement_edge = {
                        "source_threshold_a_i32": int.from_bytes(raw[0x5C:0x60], "little", signed=True),
                        "target_threshold_a_i32": int.from_bytes(target[candidates[0]][0x5C:0x60], "little", signed=True),
                        "source_threshold_b_i32": int.from_bytes(raw[0x60:0x64], "little", signed=True),
                        "target_threshold_b_i32": int.from_bytes(target[candidates[0]][0x60:0x64], "little", signed=True),
                        "source_threshold_a_raw_hex": raw[0x5C:0x60].hex(),
                        "target_threshold_a_raw_hex": target[candidates[0]][0x5C:0x60].hex(),
                        "source_threshold_b_raw_hex": raw[0x60:0x64].hex(),
                        "target_threshold_b_raw_hex": target[candidates[0]][0x60:0x64].hex(),
                        "source_child_id": source_child,
                        "target_child_id": target_child,
                        "child_binding_source_id": source_child,
                        "child_binding_target_id": target_child,
                        "child_binding_ref": f"#/ammo_bindings/{child_index}",
                        "child_binding_scope": "same primary-cache native row-reuse scope",
                        "source_child_domain": replacement_evidence["source"]["ammo_table_index_domain"],
                        "target_child_domain": replacement_evidence["target"]["ammo_table_index_domain"],
                        "conditional_signed_context_rule": replacement_evidence["conditional_rule"],
                        "requires_same_signed_context_A_and_B_inputs": True,
                        "same_input_condition": replacement_evidence["same_input_condition"],
                        "helper_evidence_scope": replacement_evidence["scope"],
                    }
                else:
                    pre_reason = "replacement_target_child_does_not_match_unique_scoped_child_binding"
        # The paired constructor/loader and counter evidence supports only the
        # consumed +0x54/+0x58 fields. Keep every other byte (including keys,
        # descriptor, class and Name fields) under the existing guards. This
        # path is disjoint from replacement edges: the entire +0x5C..+0x67
        # region must be zero on both rows.
        source_model_selector = _u32(raw, 0x54)
        source_counter_category = _u32(raw, 0x58)
        if (pre_reason is None and model_counter_evidence is not None
                and (not candidates or source_model_selector not in (0, 1)
                     or source_counter_category != 0)):
            model_candidates = []
            model_candidate_pairs = {}
            model_class_pairs = {}
            for host_id, host_raw in target.items():
                if raw[0x5C:0x68] != bytes(12) or host_raw[0x5C:0x68] != bytes(12):
                    continue
                if raw[0x48:0x50] != host_raw[0x48:0x50]:
                    continue
                if raw[4:8] != host_raw[4:8] and name_evidence is None:
                    continue
                override_differs = raw[0xC:0x10] != host_raw[0xC:0x10]
                if raw[8:0xC] != host_raw[8:0xC]:
                    continue
                if override_differs:
                    if (override_evidence is None or raw[8:0xC] != bytes(4)
                            or host_raw[8:0xC] != bytes(4)
                            or not 0 < _u32(raw, 0xC) <= 0x7FFFFFFF
                            or not 0 < _u32(host_raw, 0xC) <= 0x7FFFFFFF
                            or _u32(raw, 0x30) != _u32(host_raw, 0x30)
                            or _u32(raw, 0x30) == 4):
                        continue
                if raw[0x10:0x54] != host_raw[0x10:0x54] or raw[0x5C:] != host_raw[0x5C:]:
                    continue
                try:
                    pair = _model_counter_pair(raw, host_raw, model_counter_evidence)
                    class_pair = None
                    if _u32(raw, 0x38) != 0 or _u32(host_raw, 0x38) != 0:
                        if ballistic_rule is None:
                            continue
                        class_pair = _class_secondary_primary_pair(
                            root, source_id, host_id, raw, host_raw, ballistic_rule)
                except ValueError:
                    continue
                model_candidates.append(host_id)
                model_candidate_pairs[host_id] = pair
                model_class_pairs[host_id] = class_pair
            if model_candidates:
                candidates = model_candidates
                model_counter_applied = True
                model_counter_pair = model_candidate_pairs.get(candidates[0]) if len(candidates) == 1 else None
                class_secondary_pair = model_class_pairs.get(candidates[0]) if len(candidates) == 1 else None
                if len(candidates) == 1:
                    override_applied = raw[0xC:0x10] != target[candidates[0]][0xC:0x10]
        reason = None
        if pre_reason is not None:
            reason = pre_reason
        elif len(candidates) != 1:
            reason = "no_unique_native_payload_candidate_after_proved_name_or_override_normalization" if (name_evidence or override_evidence) else "no_unique_exact_native_payload_candidate"
        candidate_raw = target[candidates[0]] if len(candidates) == 1 else None
        if (candidate_raw is not None and not override_applied and override_evidence is not None
                and _u32(raw, 4) == 0 and _u32(candidate_raw, 4) == 0
                and _u32(raw, 8) == 0 and _u32(candidate_raw, 8) == 0
                and _u32(raw, 0xC) > 0 and _u32(candidate_raw, 0xC) > 0
                and _u32(raw, 0x30) == _u32(candidate_raw, 0x30) != 4):
            override_applied = True
        label_guard_offsets = ((8,) if override_applied and name_evidence else
                               (4, 8) if override_applied else
                               (8, 0xC) if name_evidence else (4, 8, 0xC))
        if model_counter_applied:
            unreviewed_link_fields = (raw[0x5C:0x68] != bytes(12)
                                      or candidate_raw[0x5C:0x68] != bytes(12))
        elif replacement_applied:
            unreviewed_link_fields = (
                raw[0x58:0x5C] != bytes(4)
                or raw[0x5C:0x64] != candidate_raw[0x5C:0x64]
                or not 0 < int.from_bytes(raw[0x60:0x64], "little", signed=True)
                or not 0 < int.from_bytes(raw[0x64:0x68], "little", signed=True)
                or not 0 < int.from_bytes(candidate_raw[0x64:0x68], "little", signed=True))
        else:
            unreviewed_link_fields = raw[0x58:0x68] != bytes(16)
        if (len(candidates) == 1 and (_u32(raw, 0) != source_id or _u32(candidate_raw, 0) != candidates[0]
              or any(_u32(raw, offset) != 0 for offset in label_guard_offsets)
              or (_u32(raw, 0x38) != 0 and not (model_counter_applied and class_secondary_pair is not None))
              or (not model_counter_applied and _u32(raw, 0x54) not in (0, 1))
              or raw[0x48:0x50] != bytes(8)
              or unreviewed_link_fields)):
            reason = "nonzero_or_unreviewed_label_pointer_name_override_class_model_link_counter_replacement_dependency"
        source_override_name = target_override_name = None
        source_override_position = target_override_position = None
        source_override_index = target_override_index = None
        if override_applied and len(candidates) == 1:
            source_override_index = _u32(raw, 0xC)
            target_override_index = _u32(candidate_raw, 0xC)
            if (_u32(raw, 4) != 0 or _u32(candidate_raw, 4) != 0
                    or _u32(raw, 8) != 0 or _u32(candidate_raw, 8) != 0
                    or not 0 < source_override_index <= 0x7FFFFFFF
                    or not 0 < target_override_index <= 0x7FFFFFFF
                    or _u32(raw, 0x30) != _u32(candidate_raw, 0x30)
                    or _u32(raw, 0x30) == 4):
                reason = "name_override_branch_conditions_not_satisfied"
            else:
                source_override_name, source_override_position = _dictionary_entry(
                    root, ROOT / "db/dictionaries/cmbs_names.json", source_override_index, "CMBS")
                target_override_name, target_override_position = _dictionary_entry(
                    root, ROOT / "db/dictionaries/cmsf2_names.json", target_override_index, "CMSF2")
                if (source_override_name.get("text") != target_override_name.get("text")
                        or source_override_name.get("translations", {}) != target_override_name.get("translations", {})):
                    reason = "ammo_name_override_text_or_translation_mismatch"
        source_name_index = _u32(raw, 4)
        source_name, source_name_position = _dictionary_entry(
            root, ROOT / "db/dictionaries/cmbs_names.json", source_name_index, "CMBS")
        target_name_index = _u32(target[candidates[0]], 4) if len(candidates) == 1 else None
        target_name = None
        target_name_position = None
        if target_name_index is not None:
            target_name, target_name_position = _dictionary_entry(
                root, ROOT / "db/dictionaries/cmsf2_names.json", target_name_index, "CMSF2")
            if (source_name.get("text") != target_name.get("text")
                    or source_name.get("translations", {}) != target_name.get("translations", {})):
                reason = "ammo_name_text_or_translation_mismatch"
        if reason is None:
            key = _u32(raw, 0x10)
            if not 0 < key <= 0x7FFF or source_keys[key] != [source_id] or host_keys[key] != candidates:
                reason = "persistent_key_not_unique_or_not_positive_signed16"
        descriptor_id = _u32(raw, 0x14)
        if reason is None:
            if not 0 <= descriptor_id < 40:
                reason = "physical_descriptor_header_not_captured"
            else:
                source_descriptor = physical_rows["CMBS"][descriptor_id]
                host_descriptor = physical_rows["CMSF2"][descriptor_id]
                if (source_descriptor[:0x44] != host_descriptor[:0x44]
                        or source_descriptor[0x48:] != host_descriptor[0x48:]):
                    reason = "physical_descriptor_payload_or_header_differs_beyond_Name"
        if reason is None:
            if descriptor_id not in descriptors:
                try:
                    descriptors[descriptor_id] = _descriptor_binding_with_primary_effect_scope(
                        root, descriptor_id, effect_scope, descriptor_label_evidence)
                except ValueError as error:
                    descriptors[descriptor_id] = {"unresolved_reason": str(error)}
            descriptor = descriptors[descriptor_id]
            if descriptor.get("unresolved_reason"):
                reason = descriptor["unresolved_reason"]
            elif not descriptor["consumer_window_equal_except_local_name_index"]:
                reason = "descriptor_consumer_payload_mismatch_beyond_local_Name"
            elif not descriptor["native_name_equal"]:
                if (descriptor_label_evidence is None
                        or not descriptor.get("nested_subview_equal")
                        or not descriptor.get("nested_effect_equal")
                        or descriptor.get("descriptor_label_difference", {}).get("native_name_mapping_applied") is not False):
                    reason = "descriptor_Name_differs_without_closed_primary_cache_label_scope"
        if reason is not None:
            unresolved.append({"source_id": source_id, "exact_payload_candidates": candidates,
                               "descriptor_id": descriptor_id, "reason": reason})
            continue
        binding = {"source_id": source_id, "target_id": candidates[0], "source_persistent_key": key,
                         "source_address": f"0x{SOURCE_BASE + source_id * 108:08X}",
                         "target_address": f"0x{HOST_BASE + candidates[0] * 108:08X}",
                         "record_equal_except_ordinal": raw[4:] == target[candidates[0]][4:],
                         "record_equal_except_ordinal_and_proved_name_index": raw[8:] == target[candidates[0]][8:],
                         "source_name_index": source_name_index, "target_name_index": target_name_index,
                         "source_name_text": source_name.get("text"), "target_name_text": target_name.get("text"),
                         "source_name_translations": source_name.get("translations", {}),
                         "target_name_translations": target_name.get("translations", {}),
                         "name_dictionary_refs": {
                             "source": f"db/dictionaries/cmbs_names.json#/{source_name_position}",
                             "target": f"db/dictionaries/cmsf2_names.json#/{target_name_position}"},
                         "name_index_normalization_applied": source_name_index != target_name_index,
                         "descriptor_evidence": descriptors[descriptor_id],
                         **({
                             "descriptor_label_difference_normalization_applied": True,
                             "descriptor_label_normalization_scope": descriptor_label_evidence["scope"],
                             "descriptor_label_normalization_is_global_mapping": False,
                         } if descriptors[descriptor_id].get("descriptor_label_difference") else {}),
                         "physical_descriptor_header_equal": True,
                         "physical_descriptor_header_value": _u32(source_descriptor, 0),
                         "physical_descriptor_capture_ref": "db/derived/equipment/ammo_physical_descriptor_plans.json#/native_evidence",
                          "direct_label_pointer": 0,
                          "name_override_indices": [_u32(raw, 8), _u32(raw, 0xC)],
                          "target_name_override_indices": [_u32(candidate_raw, 8), _u32(candidate_raw, 0xC)],
                         "class38_index": 0, "nested_secondary_index": 0, "model_selector": _u32(raw, 0x54),
                         "model_scope": ("captured paired kind/token projection" if model_counter_applied else
                                         "native no-model guard" if _u32(raw, 0x54) == 0 else
                                         "captured kind/token selector 1"),
                         "native_consumer_projection_scope": effect_scope["scope"],
                         "ignored_effect_view_tail_offset_bytes": 0x1C,
                         "effect_view_tail_rule_applied": (
                             descriptors[descriptor_id]["source_effect_tail_raw_hex"]
                             != descriptors[descriptor_id]["target_effect_tail_raw_hex"]),
                         "effect_view_tail_raw_hex": {
                             "source": descriptors[descriptor_id]["source_effect_tail_raw_hex"],
                             "target": descriptors[descriptor_id]["target_effect_tail_raw_hex"]},
                          "effect_view_tail_policy": "excluded only from the captured primary-cache effect-consumer projection; full physical descriptor bytes remain strict",
                          "consumer_scope": "primary ballistic-cache initializer only; not inventory, vehicle, or global Ammo identity"}
        if replacement_edge is not None:
            binding["replacement_edge_normalization_applied"] = True
            binding["replacement_edge"] = replacement_edge
            binding["record_equal_except_ordinal_name_override_and_mapped_replacement_child"] = True
            binding["replacement_edge_normalization_scope"] = (
                "primary-cache existing host-parent-row reuse only; +0x5C/+0x60 thresholds preserved bytewise, "
                "+0x64 normalized only to an already-bound same-scope child; +0x58 remains zero; no leaf substitution")
            binding["replacement_edge_normalization_requires_same_signed_context_A_and_B"] = True
        if model_counter_applied and model_counter_pair is not None:
            binding.update({
                "model_counter_normalization_applied": True,
                "model_counter_projection": model_counter_pair,
                "source_model_selector": model_counter_pair["source_model_selector"],
                "target_model_selector": model_counter_pair["target_model_selector"],
                "source_counter_category": model_counter_pair["source_counter_category"],
                "target_counter_category": model_counter_pair["target_counter_category"],
                "model_counter_normalization_scope": (
                    "primary ballistic-cache existing host-row reuse only; +0x54 and +0x58 are the only Ammo payload fields normalized; "
                    "+0x5C/+0x60/+0x64 remain zero on both rows; asset bytes, resolver outputs, vptrs, global selectors and runtime are unproved"),
                "record_equal_except_ordinal_name_fields_and_model_counter_fields": (
                    raw[0x10:0x54] == candidate_raw[0x10:0x54]
                    and raw[0x5C:] == candidate_raw[0x5C:]),
            })
        if model_counter_applied and class_secondary_pair is not None:
            binding["class_secondary_primary_projection"] = class_secondary_pair
            binding["class38_index"] = class_secondary_pair["source_class38_index"]
            binding["target_class38_index"] = class_secondary_pair["target_class38_index"]
            binding["nested_secondary_index"] = class_secondary_pair["source_secondary_index"]
            binding["target_nested_secondary_index"] = class_secondary_pair["target_secondary_index"]
        if override_applied:
            binding.update({"source_name_override_index": source_override_index,
                            "target_name_override_index": target_override_index,
                            "source_name_override_text": source_override_name.get("text"),
                            "target_name_override_text": target_override_name.get("text"),
                            "source_name_override_translations": source_override_name.get("translations", {}),
                            "target_name_override_translations": target_override_name.get("translations", {}),
                            "name_override_dictionary_refs": {
                                "source": f"db/dictionaries/cmbs_names.json#/{source_override_position}",
                                "target": f"db/dictionaries/cmsf2_names.json#/{target_override_position}"},
                            "name_override_index_normalization_applied": source_override_index != target_override_index,
                            "record_equal_except_ordinal_and_proved_name_and_override_indices": (
                                raw[4:0xC] == candidate_raw[4:0xC]
                                and raw[0x10:] == candidate_raw[0x10:]),
                            "name_override_normalization_scope": "primary-cache host-row reuse candidate; +0x0C normalized only with paired native formatter Name-section evidence, +0x04/+0x08 zero, and matching non-4 +0x30"})
        bindings.append(binding)
        binding_by_source[source_id] = (len(bindings) - 1, binding)
    return bindings, unresolved, {"class0_dependency_evidence": "db/derived/equipment/cmbs_ammo_class38_wave33.json",
                                   "source_ammo_stage": source_doc["initialization_stage"],
                                   "target_ammo_stage": target_doc["initialization_stage"],
                                   "model_selector_1": model_one,
                                    "name_index_normalization_evidence": name_evidence,
                                    "name_override_index_normalization_evidence": override_evidence,
                                    "replacement_consumer_evidence": replacement_evidence,
                                   "model_counter_consumer_evidence": model_counter_evidence,
                                   "descriptor_label_primary_cache_evidence": descriptor_label_evidence,
                                    "replacement_dependency_only_bindings": 0}


def build_slots(source_native: Path, root: Path, caller_root: Path, factory_root: Path, operands_root: Path,
                 name_caller_results: Path | None = None, name_function_results: Path | None = None,
                 name_override_token_results: Path | None = None,
                 replacement_consumer_results: Path | None = None,
                 model_constructor_results: Path | None = None,
                 model_loader_results: Path | None = None,
                 descriptor_label_callee_results: Path | None = None) -> dict:
    if descriptor_label_callee_results is not None:
        raise ValueError(
            "descriptor-label projection remains candidate-only: typed pointer def-use coverage is incomplete")
    rule = consumer_rule(caller_root, factory_root, operands_root, root)
    native = _read(source_native)["primary_native_key_reader_rows"]
    if native["row_stride_bytes"] != 728 or int(native["row_base"], 16) != 0xBFA8B0:
        raise ValueError("Primary slot conversion requires the evidenced physical CMBS rows")
    if len(native["entries"]) != native["reader_entry_count"]:
        raise ValueError("Primary physical row capture is incomplete")
    used = set()
    for row in native["entries"]:
        raw = bytes.fromhex(row["raw_hex"])
        for slot in range(24):
            ammo_id = _u32(raw, 0x24 + slot * 12)
            if ammo_id == 0:
                break
            used.add(ammo_id)
    if (name_caller_results is None) != (name_function_results is None):
        raise ValueError("Both Name caller and full-function evidence roots are required")
    if (name_override_token_results is not None
            and (name_caller_results is None or name_function_results is None)):
        raise ValueError("Name override token evidence requires Name caller and full-function evidence roots")
    name_evidence = (_name_normalization_evidence(root, name_caller_results, name_function_results)
                     if name_caller_results is not None else None)
    override_evidence = (_name_override_evidence(root, name_override_token_results, name_function_results)
                         if name_override_token_results is not None else None)
    replacement_evidence = (_replacement_consumer_evidence(root, replacement_consumer_results)
                            if replacement_consumer_results is not None else None)
    if (model_constructor_results is None) != (model_loader_results is None):
        raise ValueError("Both model constructor and loader evidence roots are required")
    model_counter_evidence = (
        _model_counter_consumer_evidence(root, model_constructor_results, model_loader_results)
        if model_constructor_results is not None else None)
    descriptor_label_evidence = (
        _descriptor_label_cache_evidence(root, descriptor_label_callee_results,
                                         rule["effect_consumer_projection"])
        if descriptor_label_callee_results is not None else None)
    bindings, unresolved, dependencies = _reuse_catalog(root, used, rule["effect_consumer_projection"],
                                                         name_evidence, override_evidence, replacement_evidence,
                                                         model_counter_evidence, rule,
                                                         descriptor_label_evidence)
    replacement_edge_bindings = sum(bool(binding.get("replacement_edge_normalization_applied"))
                                    for binding in bindings)
    binding_map = {binding["source_id"]: (index, binding) for index, binding in enumerate(bindings)}
    projections, counts = [], Counter()
    for ordinal, row in enumerate(native["entries"]):
        raw = bytes.fromhex(row["raw_hex"])
        if (row["index"] != ordinal or row["status"] != "captured" or len(raw) != 728
                or int(row["address"], 16) != 0xBFA8B0 + ordinal * 728
                or _u32(raw, 4) != row["reader_key_dword_u32"]):
            raise ValueError("Incomplete source primary slot row")
        fields = [{"offset_bytes": 0x164, "source_raw_hex": raw[0x164:0x168].hex(),
                   "raw_hex": raw[0x164:0x168].hex(), "role": "shared_native_float_parameter"}]
        slots = []
        terminated = False
        for slot in range(24):
            offset = 0x24 + slot * 12
            source_id = _u32(raw, offset)
            for within in (4, 8):
                fields.append({"offset_bytes": offset + within, "source_raw_hex": raw[offset + within:offset + within + 4].hex(),
                               "raw_hex": raw[offset + within:offset + within + 4].hex(), "role": "native_float_slot_parameter", "slot_index": slot})
            slot_info = {"slot_index": slot, "source_ammo_id": source_id, "reached_before_zero_terminator": not terminated}
            if source_id == 0:
                slot_info["status"] = "captured_inactive_zero_word" if terminated else "verified_native_zero_terminator"
                fields.append({"offset_bytes": offset, "source_raw_hex": raw[offset:offset + 4].hex(),
                               "raw_hex": "00000000", "role": slot_info["status"], "slot_index": slot})
                terminated = True
                counts["zero_id_words"] += 1
            elif terminated:
                slot_info["status"] = "inactive_nonzero_id_preserved_unmapped"
            elif source_id in binding_map:
                index, binding = binding_map[source_id]
                slot_info.update({"status": "scoped_native_existing_row_reuse", "target_ammo_id": binding["target_id"], "binding_index": index})
                fields.append({"offset_bytes": offset, "source_raw_hex": raw[offset:offset + 4].hex(),
                               "raw_hex": binding["target_id"].to_bytes(4, "little").hex(), "role": "scoped_ammo_id_binding", "slot_index": slot,
                               "binding_index": index})
                counts["resolved_active_id_slots"] += 1
            else:
                slot_info["status"] = "active_ammo_identity_unmapped"
                counts["unresolved_active_id_slots"] += 1
            slots.append(slot_info)
        projections.append({"source_primary_index": ordinal, "source_reader_key_u32": row["reader_key_dword_u32"],
                            "target_primary_index": None, "fields": fields, "slots": slots})
    return {"schema": "aio.primary-ammo-slot-bindings.v1", "source_title": "CMBS", "target_title": "CMSF2",
            "runtime_ready": False, "identity_mapping_status": "unmapped", "complete_host_primary_records_emitted": 0,
            "source_capture_stage": "static_image_capture_not_reconstructed_native_initialization",
            "target_stage": "planned_host_field_bytes_not_applied", "consumer_rule": rule,
            "ammo_bindings": bindings, "unmapped_ammo_ids": unresolved, "dependency_evidence": dependencies,
            "primary_field_projections": projections, "source_native_capture_ref": str(source_native),
            "limits": ["The initializer builds ballistic lookup caches; live Ammo objects and their serialization are separate.",
                       "Descriptor equivalence is limited to the captured 0x4C consumer window and captured nested views; host model variants are reused.",
                       "Floating parameters are copied under the observed native caller/factory conditions, not used to approve unresolved Ammo IDs.",
                       "Exact row payloads are candidates only; descriptor, Name, nested effects, class and model dependencies must also agree.",
                       "No global Ammo mapping, private primary index, complete record, or runtime-ready unit is emitted."],
            "summary": {"source_primary_rows": len(projections), "slots_per_row": 24, "unique_active_ammo_ids": len(used),
                        "scoped_ammo_bindings": len(bindings), "unmapped_ammo_ids": len(unresolved),
                        "float_parameter_fields": len(projections) * 49,
                        "replacement_edge_bindings": replacement_edge_bindings,
                        "replacement_dependency_only_bindings": 0,
            "model_counter_normalized_bindings": sum(bool(binding.get("model_counter_normalization_applied"))
                                                      for binding in bindings),
                        "descriptor_label_normalized_bindings": sum(
                            bool(binding.get("descriptor_label_difference_normalization_applied"))
                            for binding in bindings),
                        **dict(counts)}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-native", type=Path, required=True)
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--caller-listings", type=Path, required=True)
    parser.add_argument("--factory-results", type=Path, required=True)
    parser.add_argument("--operand-results", type=Path, required=True)
    parser.add_argument("--name-caller-results", type=Path,
                        help="Batch72 instruction_context results; enables native Name-index normalization")
    parser.add_argument("--name-function-results", type=Path,
                        help="Full source/host title-local Name accessor function results")
    parser.add_argument("--name-override-token-results", type=Path,
                        help="Batch76 exact Name-section token reads; enables guarded +0x0C formatter Name-override normalization")
    parser.add_argument("--replacement-consumer-results", type=Path,
                        help="Batch80 paired complete replacement-helper Listing/CFG; enables scoped +0x64 mapped-child reuse")
    parser.add_argument("--model-constructor-results", type=Path,
                        help="Paired native Ammo +0x54 constructor-selected kind/token evidence")
    parser.add_argument("--model-loader-results", type=Path,
                        help="Paired full model-token loader evidence for the +0x54 projection")
    parser.add_argument("--descriptor-label-callee-results", type=Path,
                        help="Candidate-only: Batch91 paired cache descriptor leaf captures; not accepted pending alias/dataflow audit")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = build_slots(args.source_native, args.repo_root, args.caller_listings, args.factory_results,
                          args.operand_results, args.name_caller_results, args.name_function_results,
                          args.name_override_token_results, args.replacement_consumer_results,
                          args.model_constructor_results, args.model_loader_results,
                          args.descriptor_label_callee_results)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
