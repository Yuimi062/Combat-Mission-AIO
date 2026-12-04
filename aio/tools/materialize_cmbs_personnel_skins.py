#!/usr/bin/env python3
"""Materialize bounded CMBS soldier-skin bitmap candidates offline.

This emits source assets and a provenance manifest only. The catalog covers the
appearance result ids this run actually resolves (``--root-profile-requests``
or ``--result-ids``) or the captured selector-derived static-row domain; country
inputs come from the first predicate of those selector rows. Other selector
predicates, runtime winner selection, target skin binding, and live rendering
remain unresolved.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from build_resource_manifest import apply_cmbs_archive_selection, index_archive, resource_source
from convert_cmbs_personnel_appearance import build_personnel_appearance_index_projection
from materialize_cmbs_bmp2m_slice import PREFIX, copy_entry_to, read_json
from materialize_cmbs_personnel_body import (ROOT_PROFILE_REQUESTS_SCHEMA_PREFIX,
                                             _capture_body_identities,
                                             _capture_static_row_body_identities,
                                             request_result_ids)
from materialize_cmbs_vehicle_assets import TextureTargetCollision, _bitmap_candidates
from resolve_cmbs_asset_variants import load_tag_context, resolve_native_asset_variant


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "db" / "derived" / "resource_manifests" / "cmbs_to_cmsf2.json"
DEFAULT_NATIVE = ROOT / "analysis" / "porting_wave55_native_cmbs.json"
DEFAULT_HOST_NATIVE = ROOT / "analysis" / "porting_wave55_native_cmsf2.json"
DEFAULT_PROFILE = ROOT / "db" / "derived" / "infantry" / "cmbs_personnel_profile_wave55.json"
DEFAULT_RESULT18_CAPTURE = ROOT / "db" / "derived" / "infantry" / "cmbs_appearance_result18_static_image.json"
COUNTRY_STRING_BASE = 0x00C4EA0C
COUNTRY_ROW_STRIDE = 0x22C
EXPECTED_BITMAP_EXTENSION = b".bmp"
SUFFIXES = ("_specular map", "_normal map")
COMPONENT_WINDOW_BASE = 0x00B681C0
COMPONENT_WINDOW_STRIDE = 0xFF0
COMPONENT_WINDOW_LENGTH = 0x14C
COMPONENT_KEY_OFFSETS = {"uniform_default": 0x0C, "boots_default": 0x4C,
                         "compare_branch_slot": 0x10C}
ATTACHMENT_OVERRIDE_OFFSETS = {"headgear_override_input": 0x8C,
                               "chinstrap_override_input": 0xCC}


def _address(value: Any) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"(?:0x)?[0-9a-fA-F]{8}", value):
        raise ValueError(f"expected an 8-digit native address, got {value!r}")
    return int(value.removeprefix("0x"), 16)


def _capture_function(native: dict[str, Any], address: str) -> dict[str, Any]:
    for function in native.get("functions", []):
        if str(function.get("requested_entry", "")).lower().removeprefix("0x") == address.lower():
            if function.get("status") != "captured" or function.get("listing_truncated") is True:
                raise ValueError(f"native function {address} is missing, uncaptured, or listing-truncated")
            return function
    raise ValueError(f"native capture lacks required function {address}")


def _selector_country_candidates(profile_projection: dict[str, Any], result_ids: list[int]
                                 ) -> tuple[list[dict[str, Any]], list[int]]:
    """Derive exact first-predicate country candidates from the selector rows of this request set.

    Every captured profile row whose active selector result is requested contributes its own
    first-predicate value. Nothing is widened beyond the captured selector rows, and the
    runtime predicate/branch winner stays unresolved.
    """
    wanted = set(result_ids)
    sources = [*profile_projection.get("profiles", []),
               *profile_projection.get("source_fallback_profiles", [])]
    seen: set[tuple[int, int, int, int]] = set()
    candidates: dict[int, list[int]] = {}
    selector_refs: dict[int, list[dict[str, Any]]] = {}
    for profile in sources:
        if not isinstance(profile, dict):
            continue
        profile_index = profile.get("source_profile_definition_index")
        selectors = profile.get("selectors", [])
        if not isinstance(selectors, list):
            raise ValueError("profile projection has invalid selector rows")
        active_count = profile.get("active_selector_count")
        for selector in selectors:
            if not isinstance(selector, dict):
                continue
            selector_index = selector.get("selector_index")
            first = (selector.get("predicates") or {}).get("first", {})
            value = first.get("source_value")
            result = (selector.get("result_dword") or {}).get("source_value")
            if (type(selector_index) is not int or type(value) is not int
                    or type(result) is not int or type(profile_index) is not int):
                continue
            if type(active_count) is int and selector_index >= active_count:
                continue
            if result not in wanted or not 0 <= value <= 2:
                continue
            key = (profile_index, selector_index, result, value)
            if key in seen:
                continue
            seen.add(key)
            candidates.setdefault(value, []).append(result)
            selector_refs.setdefault(value, []).append({
                "source_profile_definition_index": profile_index,
                "selector_index": selector_index,
                "source_result_id": result,
                "first_predicate_source_value": value,
            })
    if not candidates:
        return [], []
    return [{"country_index_candidate": country, "profile_result_ids": sorted(set(results)),
             "selector_refs": sorted(selector_refs[country],
                                     key=lambda row: (row["source_profile_definition_index"],
                                                      row["selector_index"])),
             "selection_scope": ("first_predicate_match_only for the selector rows whose result is "
                                 "requested; other predicates and the runtime winner unresolved")}
            for country, results in sorted(candidates.items())], sorted(candidates)


def _source_fallback_selector_evidence(profile_projection: dict[str, Any]) -> dict[int, list[dict[str, Any]]]:
    """Retain exact active source selector provenance without widening country rules."""
    result: dict[int, list[dict[str, Any]]] = {}
    fallback_profiles = profile_projection.get("source_fallback_profiles", [])
    if not isinstance(fallback_profiles, list):
        raise ValueError("profile projection lacks source fallback selector captures")
    for profile in fallback_profiles:
        if not isinstance(profile, dict):
            continue
        active_count = profile.get("active_selector_count")
        selectors = profile.get("selectors", [])
        if type(active_count) is not int or not isinstance(selectors, list):
            raise ValueError("source fallback profile has invalid active selector metadata")
        for selector in selectors:
            if not isinstance(selector, dict):
                continue
            selector_index = selector.get("selector_index")
            result_id = selector.get("result_dword", {}).get("source_value")
            if type(selector_index) is not int or selector_index >= active_count:
                continue
            if type(result_id) is not int or result_id <= 0:
                continue
            item = {
                "source_profile_definition_index": profile.get("source_profile_definition_index"),
                "selector_index": selector_index,
                "selector_source_record_offset_bytes": selector.get("source_record_offset_bytes"),
                "selector_source_address": selector.get("source_address"),
                "source_result_id": result_id,
                "predicate_source_values": {
                    name: selector.get("predicates", {}).get(name, {}).get("source_value")
                    for name in ("first", "second", "third", "fourth")},
            }
            result.setdefault(result_id, []).append(item)
    for rows in result.values():
        rows.sort(key=lambda row: (row["source_profile_definition_index"], row["selector_index"]))
    return result


def _country_strings(native: dict[str, Any], candidate_indices: list[int]) -> list[dict[str, Any]]:
    table = native.get("skin_candidate_profile_windows", {})
    if _address(table.get("base")) != COUNTRY_STRING_BASE:
        raise ValueError("country string base does not match the native consumer address")
    if table.get("stride_bytes") != COUNTRY_ROW_STRIDE:
        raise ValueError("country string row stride does not match the native consumer")
    by_index = {entry.get("index"): entry for entry in table.get("entries", [])}
    results = []
    for index in candidate_indices:
        entry = by_index.get(index)
        if not entry:
            raise ValueError(f"country candidate {index} has no exact native read")
        expected_address = COUNTRY_STRING_BASE + index * COUNTRY_ROW_STRIDE
        if _address(entry.get("address")) != expected_address:
            raise ValueError(f"country candidate {index} address is inconsistent with the table stride")
        try:
            raw = bytes.fromhex(entry.get("raw_hex", ""))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"country candidate {index} has invalid raw_hex") from exc
        if len(raw) != table.get("read_length_bytes") or not raw:
            raise ValueError(f"country candidate {index} window length does not match the native capture")
        nul = raw.find(b"\0")
        if nul <= 0:
            raise ValueError(f"country candidate {index} lacks a complete nonempty NUL-terminated string")
        name_bytes = raw[:nul]
        if any(byte > 0x7F for byte in name_bytes):
            raise ValueError(f"country candidate {index} is non-ASCII; filename encoding is unresolved")
        name = name_bytes.decode("ascii")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]*", name):
            raise ValueError(f"country candidate {index} contains unsafe filename characters")
        results.append({"country_index_candidate": index, "address": f"0x{expected_address:08X}",
                        "read_raw_hex": entry["raw_hex"], "read_length_bytes": len(raw),
                        "nul_terminated_string_bytes_hex": name_bytes.hex(),
                        "country_name_candidate": name})
    return results


def _literal_bytes(native: dict[str, Any], section: str, expected_address: int,
                   expected_length: int, expected: bytes) -> bytes:
    capture = native.get("skin_bitmap_exact_literal_reads", {}).get(section, {})
    if capture.get("read_length_bytes") != expected_length:
        raise ValueError(f"native literal {section} has an unexpected capture length")
    matches = [entry for entry in capture.get("entries", [])
               if _address(entry.get("address")) == expected_address]
    if len(matches) != 1:
        raise ValueError(f"native literal {section} lacks one exact read at 0x{expected_address:08X}")
    try:
        raw = bytes.fromhex(matches[0].get("raw_hex", ""))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"native literal {section} has invalid raw_hex") from exc
    if raw != expected:
        raise ValueError(f"native literal {section} differs from the reviewed byte sequence")
    return raw


def _validate_bitmap_reader(native: dict[str, Any]) -> dict[str, str]:
    for address in ("006a8640", "00643130", "00643020", "00611860", "006964a0", "006925d0", "00695a20"):
        _capture_function(native, address)
    extension = _literal_bytes(native, "bitmap_extension_reads", 0x00BA8828, 4, EXPECTED_BITMAP_EXTENSION)
    specular = _literal_bytes(native, "specular_suffix_reads", 0x00BA87EC, 13,
                              b"_specular map")
    normal = _literal_bytes(native, "normal_suffix_reads", 0x00BA87E0, 11,
                            b"_normal map")
    skin_suffix = _literal_bytes(native, "profile_skin_suffix_reads", 0x00BAADE4, 13,
                                 b"-soldier-skin")
    compare_literals = native.get("skin_bitmap_exact_literal_reads", {}).get(
        "skin_component_compare_literal_reads", {}).get("entries", [])
    expected_compare_literals = {
        0x00BAADD0: (16, b"placeholder skin"),
        0x00BAADF4: (17, b"placeholder boots"),
        0x00BAADA4: (19, b"placeholder headset"),
    }
    for address, (length, expected) in expected_compare_literals.items():
        matching = [row for row in compare_literals if _address(row.get("address")) == address]
        if len(matching) != 1 or matching[0].get("read_length_bytes") != length:
            raise ValueError(f"native compare literal capture is missing at 0x{address:08X}")
        try:
            raw = bytes.fromhex(matching[0].get("raw_hex", ""))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"native compare literal at 0x{address:08X} has invalid raw_hex") from exc
        if raw != expected:
            raise ValueError(f"native compare literal at 0x{address:08X} differs from exact bytes")
    return {"extension": extension.decode("ascii"), "specular_suffix": specular.decode("ascii"),
            "normal_suffix": normal.decode("ascii"),
            "profile_skin_suffix": skin_suffix.decode("ascii"),
            "placeholder_skin": "placeholder skin",
            "placeholder_boots": "placeholder boots",
            "placeholder_headset": "placeholder headset"}


def _validate_attachment_override_consumer(native: dict[str, Any],
                                           host_native: dict[str, Any]) -> dict[str, str]:
    """Confirm the captured override call forwards a bitmap stem to each title's selector."""
    if native.get("program") != "cmbs_unpacked.exe":
        raise ValueError("source evidence must explicitly identify cmbs_unpacked.exe")
    if host_native.get("program") != "CM Shock Force 2.exe":
        raise ValueError("host evidence must explicitly identify CM Shock Force 2.exe")
    source_selector = _capture_function(native, "00640a70")
    source_variant = _capture_function(native, "006409a0")
    host_selector = _capture_function(host_native, "006397a0")
    host_variant = _capture_function(host_native, "006396d0")
    source_code = source_selector.get("decompiled_code", "")
    source_variant_code = source_variant.get("decompiled_code", "")
    host_code = host_selector.get("decompiled_code", "")
    host_variant_code = host_variant.get("decompiled_code", "")
    for required in ("FUN_006409a0", "FUN_00611860"):
        if required not in source_code:
            raise ValueError(f"source FUN_00640A70 evidence lacks expected downstream call {required}")
    for required in ("FUN_00462150(0x20)", "_itoa(param_1 + 1", "FUN_006964a0(param_2,1)"):
        if required not in source_variant_code:
            raise ValueError(f"source FUN_006409A0 capture lacks expected candidate rule {required}")
    if "DAT_00d7c460" not in source_variant_code or "FUN_00644d90()" not in source_variant_code:
        raise ValueError("source FUN_006409A0 capture lacks the native dynamic-cap condition")
    for required in ("FUN_006396d0", "FUN_0060a990"):
        if required not in host_code:
            raise ValueError(f"host FUN_006397A0 evidence lacks expected downstream call {required}")
    for required in ("FUN_00463940(0x20)", "_itoa(param_1 + 1", "FUN_0068e830(param_2,1)"):
        if required not in host_variant_code:
            raise ValueError(f"host FUN_006396D0 capture lacks expected candidate rule {required}")
    if "DAT_00e598c0" not in host_variant_code or "FUN_0063d4a0()" not in host_variant_code:
        raise ValueError("host FUN_006396D0 capture lacks the native dynamic-cap condition")
    source_variant_listing = {str(row.get("address", "")).lower(): row.get("text", "")
                              for row in source_variant.get("listing", [])}
    host_variant_listing = {str(row.get("address", "")).lower(): row.get("text", "")
                            for row in host_variant.get("listing", [])}
    source_variant_points = {
        "006409c8": "CALL 0x006964a0",
        "006409ef": "CALL 0x00644d90",
        "00640a13": "PUSH 0x20",
        "00640a17": "CALL 0x00462150",
        "00640a58": "CALL 0x006964a0",
    }
    host_variant_points = {
        "006396f8": "CALL 0x0068e830",
        "0063971f": "CALL 0x0063d4a0",
        "00639743": "PUSH 0x20",
        "00639747": "CALL 0x00463940",
        "00639788": "CALL 0x0068e830",
    }
    if any(source_variant_listing.get(address) != expected
           for address, expected in source_variant_points.items()):
        raise ValueError("source FUN_006409A0 Listing differs from the reviewed candidate sequence")
    if any(host_variant_listing.get(address) != expected
           for address, expected in host_variant_points.items()):
        raise ValueError("host FUN_006396D0 Listing differs from the reviewed candidate sequence")
    caller = _capture_function(native, "006a5670")
    listing = {str(row.get("address", "")).lower(): row.get("text", "")
               for row in caller.get("listing", [])}
    required_calls = {
        "006a59f1": "CALL 0x00640c60",
        "006a5ad5": "CALL 0x00640cb0",
    }
    if any(listing.get(address) != expected for address, expected in required_calls.items()):
        raise ValueError("source attachment override/fallback callsites differ from the captured Listing")
    host_caller = _capture_function(host_native, "0069d760")
    host_listing = {str(row.get("address", "")).lower(): row.get("text", "")
                    for row in host_caller.get("listing", [])}
    host_required_calls = {
        "0069dae1": "CALL 0x00639990",
        "0069dc1c": "CALL 0x006399e0",
    }
    if any(host_listing.get(address) != expected for address, expected in host_required_calls.items()):
        raise ValueError("host attachment override/fallback callsites differ from the captured Listing")
    return {
        "source_selector_function": "FUN_00640A70 @ 0x00640A70",
        "source_variant_candidate_function": "FUN_006409A0 @ 0x006409A0",
        "source_bitmap_loader": "FUN_00611860 @ 0x00611860",
        "host_selector_function": "FUN_006397A0 @ 0x006397A0",
        "host_variant_candidate_function": "FUN_006396D0 @ 0x006396D0",
        "host_bitmap_loader": "FUN_0060A990 @ 0x0060A990",
        "source_override_call": "FUN_00640C60 @ 0x006A59F1",
        "source_fallback_call": "FUN_00640CB0 @ 0x006A5AD5",
        "host_override_call": "FUN_00639990 @ 0x0069DAE1",
        "host_fallback_call": "FUN_006399E0 @ 0x0069DC1C",
        "native_selector_argument": "-2 (wildcard; allows the material candidate loop)",
        "source_variant_listing": "FUN_006409A0 @ 0x006409A0; 0x6409C8/09EF/0A13/0A17/0A58",
        "host_variant_listing": "FUN_006396D0 @ 0x006396D0; 0x6396F8/971F/9743/9747/9788",
        "candidate_set_semantics": "SOURCE_CANDIDATE_SUPERSET_NOT_LIVE_SEQUENCE",
        "source_dynamic_cap": "DAT_00D7C460 gates FUN_00644D90; runtime getter value unresolved",
        "host_dynamic_cap": "DAT_00E598C0 gates FUN_0063D4A0; runtime getter value unresolved",
        "native_selection": "Random native selection among successful candidates; runtime winner unresolved",
    }


def _cstring_window(raw_window: bytes, offset: int, role: str) -> tuple[str, int] | None:
    if offset < 0 or offset >= len(raw_window):
        raise ValueError(f"{role} offset is outside captured component window")
    tail = raw_window[offset:offset + 0x40]
    nul = tail.find(b"\0")
    if nul < 0:
        raise ValueError(f"{role} lacks NUL within its captured 0x40-byte consumer window")
    raw = tail[:nul]
    if not raw:
        return None
    if any(byte > 0x7F for byte in raw):
        raise ValueError(f"{role} is non-ASCII; source filename encoding is unresolved")
    value = raw.decode("ascii")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]*", value):
        raise ValueError(f"{role} contains unsafe key characters")
    return value, nul


def _raw_cstring(raw_window: bytes, offset: int) -> str | None:
    if offset < 0 or offset >= len(raw_window):
        raise ValueError("raw string offset is outside captured component window")
    nul = raw_window.find(b"\0", offset)
    if nul < 0:
        raise ValueError("raw component string lacks NUL in captured window")
    value = raw_window[offset:nul]
    if not value:
        return ""
    if any(byte > 0x7F for byte in value):
        raise ValueError("raw component string is non-ASCII")
    return value.decode("ascii")


def _component_key_windows(native: dict[str, Any], result_ids: list[int],
                           supplemental_windows: dict[int, dict[str, Any]] | None = None
                           ) -> list[dict[str, Any]]:
    capture = native.get("skin_component_consumer_prefix_windows", {})
    if _address(capture.get("base")) != COMPONENT_WINDOW_BASE:
        raise ValueError("skin component consumer-window base differs from native table base")
    if capture.get("stride_bytes") != COMPONENT_WINDOW_STRIDE or capture.get("read_length_bytes") != COMPONENT_WINDOW_LENGTH:
        raise ValueError("skin component consumer-window stride/length differs from exact capture")
    entries = {row.get("index"): row for row in capture.get("entries", [])}
    supplemental_windows = supplemental_windows or {}
    output = []
    for result_id in result_ids:
        row = supplemental_windows.get(result_id) or entries.get(result_id)
        if not row:
            raise ValueError(f"profile result {result_id} lacks a component consumer window")
        expected_address = COMPONENT_WINDOW_BASE + result_id * COMPONENT_WINDOW_STRIDE
        if _address(row.get("address")) != expected_address:
            raise ValueError(f"profile result {result_id} window address is inconsistent with stride")
        raw = bytes.fromhex(row.get("raw_hex", ""))
        if len(raw) != COMPONENT_WINDOW_LENGTH:
            raise ValueError(f"profile result {result_id} window length is not 0x14C")
        key_fields, attachment_override_inputs = [], []
        for role, offset in COMPONENT_KEY_OFFSETS.items():
            parsed = _cstring_window(raw, offset, f"result {result_id} {role}")
            if parsed is not None:
                value, nul_offset = parsed
                key_fields.append({"role": role, "source_value": value,
                                   "source_offset_bytes": offset,
                                   "source_address": f"0x{expected_address + offset:08X}",
                                   "nul_offset_from_field": nul_offset})
        for role, offset in ATTACHMENT_OVERRIDE_OFFSETS.items():
            parsed = _cstring_window(raw, offset, f"result {result_id} {role}")
            if parsed is not None:
                value, nul_offset = parsed
                attachment_override_inputs.append({
                    "role": role, "source_value": value,
                    "source_offset_bytes": offset,
                    "source_address": f"0x{expected_address + offset:08X}",
                    "nul_offset_from_field": nul_offset,
                    "selected_when_attachment_label_matches": "headgear" if offset == 0x8C else "chinstrap",
                    "attachment_label_source_rule": (
                        "this+4 index; prefix==0 uses B61A4C + index*0x3C, "
                        "otherwise B66B10 + prefix*0x20"),
                    "consumer_call": "FUN_00640C60 @ 0x006A59F1",
                    "fallback_call": "FUN_00640CB0 @ 0x006A5AD5",
                    "bitmap_key_resolution": "FORWARDED_AS_MATERIAL_KEY_TO_FUN_00640A70; native bitmap candidates are enumerated below",
                    "static_mdr_asset_coverage": "NOT_EMITTED_AS_AN_OVERRIDE_MAPPING; overlap unknown",
                })
        output.append({"source_profile_result_id": result_id,
                       "consumer_window_address": f"0x{expected_address:08X}",
                       "consumer_window_raw_hex": row["raw_hex"],
                       "view_kind": capture.get("view_kind", "consumer_window"),
                       "capture_provenance": row.get("capture_provenance", {
                           "source_ref": "analysis/porting_wave55_native_cmbs.json#/skin_component_consumer_prefix_windows",
                           "capture_stage": "captured_consumer_prefix",
                           "request_selection_status": "derived_from_current_profile_projection",
                       }),
                       "bitmap_key_candidates": key_fields,
                       "attachment_override_input_candidates": attachment_override_inputs})
    return output


def _special_skin_key_candidates(native: dict[str, Any], component_windows: list[dict[str, Any]],
                                 profile_candidates: list[dict[str, Any]],
                                 countries: list[dict[str, Any]], suffix_literal: str,
                                 supplemental_name_identities: list[dict[str, Any]] | None = None
                                 ) -> list[dict[str, Any]]:
    chain = native.get("body_model_name_identity_chains", {})
    if chain.get("skin_suffix_offset_bytes") != 0x30 or chain.get("name_consumer_window_bytes") != 0x44:
        raise ValueError("body-name consumer window does not match the reviewed 0x44/+0x30 layout")
    if _address(chain.get("name_consumer_window_base")) != 0x00B60634 or chain.get("name_consumer_window_stride_bytes") != 0x44:
        raise ValueError("body-name consumer window base/stride differs from the captured native table")
    chain_by_result = {row.get("outer_index"): row for row in chain.get("entries", [])}
    for identity in supplemental_name_identities or []:
        result_id = identity.get("source_outer_result_index")
        normalized = {
            "status": "captured",
            "name_index": identity["source_body_name_index"],
            "name_window_address": identity["source_name_consumer_window_address"],
            "name_window_raw_hex": identity["source_name_consumer_window_raw_hex"],
            "body_stem_at_0": identity["source_body_stem"],
            "skin_suffix_at_48": identity["source_skin_suffix_at_plus_0x30"],
            "identity_evidence_refs": identity["source_identity_evidence_refs"],
            "capture_stage": identity.get("source_capture_stage"),
        }
        existing = chain_by_result.get(result_id)
        if existing:
            same = (
                existing.get("name_index") == normalized.get("name_index")
                and _address(existing.get("name_window_address")) == _address(normalized.get("name_window_address"))
                and bytes.fromhex(existing.get("name_window_raw_hex", "")) == bytes.fromhex(normalized.get("name_window_raw_hex", ""))
                and existing.get("body_stem_at_0") == normalized.get("body_stem_at_0")
                and existing.get("skin_suffix_at_48") == normalized.get("skin_suffix_at_48"))
            if not same:
                raise ValueError(f"static and native Name identity disagree for result {result_id}")
            normalized = {**existing, **normalized}
        chain_by_result[result_id] = normalized
    country_by_index = {row["country_index_candidate"]: row["country_name_candidate"] for row in countries}
    country_by_result: dict[int, list[int]] = {}
    for profile_row in profile_candidates:
        for result_id in profile_row["profile_result_ids"]:
            country_by_result.setdefault(result_id, []).append(profile_row["country_index_candidate"])
    result = []
    for component in component_windows:
        result_id = component["source_profile_result_id"]
        entry = chain_by_result.get(result_id)
        if not entry or entry.get("status") != "captured":
            raise ValueError(f"result {result_id} lacks its captured body-name consumer window")
        try:
            raw = bytes.fromhex(entry.get("name_window_raw_hex", ""))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"result {result_id} body-name window has invalid raw_hex") from exc
        if len(raw) != 0x44:
            raise ValueError(f"result {result_id} body-name window is not exactly 0x44 bytes")
        component_raw = bytes.fromhex(component["consumer_window_raw_hex"])
        name_index = int.from_bytes(component_raw[8:12], "little")
        if name_index != entry.get("name_index"):
            raise ValueError(f"result {result_id} component +0x08 index disagrees with name-chain capture")
        expected_name_address = 0x00B60634 + name_index * 0x44
        if _address(entry.get("name_window_address")) != expected_name_address:
            raise ValueError(f"result {result_id} body-name window address does not match indexed table formula")
        suffix_window = raw[0x30:0x44]
        nul = suffix_window.find(b"\0")
        if nul < 0:
            raise ValueError(f"result {result_id} +0x30 suffix lacks NUL in captured 0x14-byte span")
        suffix_bytes = suffix_window[:nul]
        if any(byte > 0x7F for byte in suffix_bytes):
            raise ValueError(f"result {result_id} +0x30 suffix is non-ASCII")
        suffix = suffix_bytes.decode("ascii")
        if suffix != entry.get("skin_suffix_at_48"):
            raise ValueError(f"result {result_id} parsed suffix disagrees with exact captured bytes")
        country_candidates = sorted(set(country_by_result.get(result_id, [])))
        keys = []
        for country_index in country_candidates:
            country = country_by_index[country_index]
            key = country + ("-" + suffix if suffix else "") + suffix_literal
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]*", key):
                raise ValueError(f"result {result_id} generated native special key has unsafe characters")
            keys.append({"country_index_candidate": country_index,
                         "country_name_candidate": country,
                         "name_window_address": "0x" + str(entry["name_window_address"]).upper(),
                         "name_suffix_offset_bytes": 0x30,
                         "name_suffix_raw_hex": suffix_window.hex(),
                         "name_suffix_candidate": suffix,
                         "generated_bitmap_key_candidate": key})
        result.append({"source_profile_result_id": result_id,
                       "component_row_address": component["consumer_window_address"],
                       "component_row_name_index": name_index,
                       "name_window_address_formula": f"0x00B60634 + {name_index} * 0x44",
                       "name_window_indexed_address": f"0x{expected_name_address:08X}",
                       "name_window_raw_hex": entry["name_window_raw_hex"],
                       "name_suffix_actual_bytes_hex": suffix_bytes.hex(),
                       "special_discriminator": "placeholder skin",
                       "branch": "country + optional '-' + Name consumer +0x30 suffix + '-soldier-skin'",
                       "key_candidates": keys,
                       "runtime_branch_selected": "UNKNOWN",
                       **({"name_identity_status": "CAPTURED_STATIC_IDENTITY; NOT_RUNTIME_NORMALIZED",
                           "name_body_stem": entry.get("body_stem_at_0"),
                           "name_skin_suffix": suffix,
                           "name_identity_evidence_refs": entry.get("identity_evidence_refs"),
                           "special_country_key_scope_status": "NOT_IN_REQUEST_SELECTOR_SCOPE"}
                          if component.get("capture_provenance", {}).get("request_selection_status") == "not_in_selector_scope"
                          else {})})
    return result


def _native_selection_summary(request: str, resolution: dict[str, Any]) -> dict[str, Any]:
    """Summarize one native resolution without promoting a default to a winner."""
    native = resolution.get("native_filename_selection") or {}
    match = resolution.get("selected_source_match") or {}
    return {
        "requested_filename": resolution.get("requested_filename", request),
        "resolved_filename": resolution.get("resolved_filename"),
        "selected_source_filename": match.get("filename"),
        "selected_archive_path": match.get("archive_path"),
        "selected_offset": match.get("offset"),
        "selected_size": match.get("size"),
        "status": resolution.get("status"),
        "evidence": resolution.get("evidence"),
        "archive_selection": resolution.get("archive_selection"),
        "used_default": native.get("used_default"),
        "reason": native.get("reason"),
        "candidate_keys": native.get("candidate_keys", []),
        "runtime_environment": native.get("runtime_environment", False),
    }


def materialize(manifest_path: Path, native_path: Path, profile_path: Path,
                output_dir: Path, host_native_path: Path = DEFAULT_HOST_NATIVE, *,
                tag_context: Path | None = None,
                result_ids: list[int] | None = None) -> dict[str, Any]:
    """Materialize source soldier-skin bitmap candidates offline.

    ``result_ids`` scopes the catalog to the appearance result ids a run actually
    resolves (for example the ids in a ``root_profile_requests`` batch); country
    inputs are then derived from the captured selector rows whose result is
    requested. Omitting it keeps the full selector-derived static-row domain.

    ``tag_context`` is an explicit ordered JSON array of active tags. Supplying
    it, including ``[]``, resolves every logical BMP request through the native
    filename selector and materializes the actually selected archive entry
    under the logical target name. Leaving it as ``None`` keeps the previous
    exact-name candidate collection. Neither mode resolves the runtime profile,
    branch or numbered-bitmap winner.
    """
    requested_result_ids: list[int] | None = None
    if result_ids is not None:
        if (not isinstance(result_ids, (list, tuple)) or not result_ids
                or any(type(value) is not int or value <= 0 for value in result_ids)
                or len(set(result_ids)) != len(result_ids)):
            raise ValueError("result_ids must be unique positive integers")
        requested_result_ids = sorted(result_ids)
    manifest = read_json(manifest_path)
    if manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or manifest.get("source_title") != "CMBS":
        raise ValueError("expected the native-source CMBS resource manifest")
    native = read_json(native_path)
    if native.get("program") != "cmbs_unpacked.exe":
        raise ValueError("native evidence must explicitly identify cmbs_unpacked.exe")
    profile_projection = read_json(profile_path)
    if profile_projection.get("source_title") != "CMBS":
        raise ValueError("profile projection must be CMBS source data")
    bitmap_literals = _validate_bitmap_reader(native)
    host_native = read_json(host_native_path)
    override_consumer = _validate_attachment_override_consumer(native, host_native)

    # Each possible source profile result used here must have an exact captured
    # Name consumer window with an empty +0x30 skin suffix for this narrow path.
    result_ids: list[int] = []
    supplemental_windows: dict[int, dict[str, Any]] = {}
    supplemental_static_result_ids: list[int] = []
    supplemental_name_identities: list[dict[str, Any]] = []
    static_full_row_result_ids: list[int] = []
    source_selector_evidence = _source_fallback_selector_evidence(profile_projection)
    # Reuse appearance's validated full-row projection and body-name identity
    # reader. Static-image bytes are never described as runtime-normalized.
    if (native_path.resolve() == DEFAULT_NATIVE.resolve()
            and host_native_path.resolve() == DEFAULT_HOST_NATIVE.resolve()):
        appearance_projection = build_personnel_appearance_index_projection(ROOT)
        appearance_batch = appearance_projection["target_appearance_index_batch_field_writes"]
        index_rows = [*appearance_batch.get("mapped_rows", []), *appearance_batch.get("unmapped_rows", [])]
        row18_matches = [row for row in index_rows if row.get("source_appearance_result_id") == 18]
        if appearance_batch.get("static_row_bundle_used") is True:
            declared_result_ids = appearance_batch.get("source_result_ids")
            if (not isinstance(declared_result_ids, list)
                    or any(type(result_id) is not int for result_id in declared_result_ids)
                    or len(set(declared_result_ids)) != len(declared_result_ids)):
                raise ValueError("appearance static bundle has invalid selector-derived result IDs")
            row_result_ids = [row.get("source_appearance_result_id") for row in index_rows]
            if (len(row_result_ids) != len(declared_result_ids)
                    or any(type(result_id) is not int for result_id in row_result_ids)
                    or len(set(row_result_ids)) != len(row_result_ids)
                    or set(row_result_ids) != set(declared_result_ids)):
                raise ValueError("appearance mapped/unmapped rows do not uniquely cover selector-derived result IDs")
            result_ids = sorted(declared_result_ids)
            if any(result_id not in source_selector_evidence for result_id in result_ids):
                raise ValueError("appearance rows do not have unique source-fallback selector provenance")
            static_bundle_path = ROOT / "db" / "derived" / "infantry" / "cmbs_appearance_static_rows.json"
            if static_bundle_path.exists():
                body_identities = _capture_static_row_body_identities(native, read_json(static_bundle_path))
            else:
                body_identities = _capture_body_identities(native, read_json(DEFAULT_RESULT18_CAPTURE))
            identity_by_result = {row.get("source_outer_result_index"): row for row in body_identities}
            if set(identity_by_result) != set(result_ids):
                raise ValueError("validated static body-name identities do not cover selector-derived appearance rows")
            for index_row in index_rows:
                result_id = index_row["source_appearance_result_id"]
                capture = index_row.get("source_full_row_capture", {})
                raw = bytes.fromhex(capture.get("raw_hex", ""))
                expected_address = COMPONENT_WINDOW_BASE + result_id * COMPONENT_WINDOW_STRIDE
                if (capture.get("capture_stage") != "static_image_not_runtime_normalized"
                        or capture.get("constructed_from_contiguous_captured_ranges") is not False
                        or len(raw) != COMPONENT_WINDOW_STRIDE
                        or index_row.get("source_full_row_address") != f"0x{expected_address:08X}"):
                    raise ValueError(f"appearance result {result_id} has invalid full-row provenance or geometry")
                identity = identity_by_result[result_id]
                if (identity.get("source_static_result_address") != f"0x{expected_address:08X}"
                        or identity.get("source_static_result_bytes") != COMPONENT_WINDOW_STRIDE
                        or identity.get("source_static_result_prefix_hex") != raw[:12].hex()
                        or identity.get("source_capture_stage") != "static_image_not_runtime_normalized"):
                    raise ValueError(f"body-name identity evidence disagrees with appearance result {result_id}")
                static_full_row_result_ids.append(result_id)
                selector_refs = source_selector_evidence[result_id]
                in_selector_scope = result_id in source_selector_evidence
                supplemental_windows[result_id] = {
                    "index": result_id,
                    "address": index_row["source_full_row_address"],
                    "raw_hex": raw[:COMPONENT_WINDOW_LENGTH].hex(),
                    "capture_provenance": {
                        "source_ref": capture.get("source_ref"),
                        "capture_stage": capture["capture_stage"],
                        "request_selection_status": ("source_selector_link_present"
                                                      if in_selector_scope else "not_in_selector_scope"),
                        "source_fallback_selector_evidence": selector_refs,
                        "consumer_window_is_prefix_of_exact_0xFF0_static_read": True,
                        "runtime_normalization": "not_claimed",
                    },
                }
            supplemental_name_identities = [identity_by_result[result_id] for result_id in result_ids]
            supplemental_static_result_ids = [result_id for result_id in result_ids
                                              if result_id not in source_selector_evidence]
        elif row18_matches:
            # Preserve the older row-18-only supplement when a complete static
            # bundle is not available from the appearance projection.
            if len(row18_matches) != 1:
                raise ValueError("appearance batch has duplicate static result-18 rows")
            index_row = row18_matches[0]
            static_bundle_path = ROOT / "db" / "derived" / "infantry" / "cmbs_appearance_static_rows.json"
            if static_bundle_path.exists():
                body_identities = _capture_static_row_body_identities(native, read_json(static_bundle_path))
                identity_refs_field = "source_identity_evidence_refs"
            else:
                body_identities = _capture_body_identities(native, read_json(DEFAULT_RESULT18_CAPTURE))
                identity_refs_field = "identity_evidence_refs"
            supplemental_name_identities = [row for row in body_identities
                                            if row.get("source_outer_result_index") == 18]
            if len(supplemental_name_identities) != 1:
                raise ValueError("body identity capture lacks one validated result-18 Name window")
            supplemental_name_identities = [{
                **identity,
                "source_identity_evidence_refs": identity.get(
                    "source_identity_evidence_refs", identity.get(identity_refs_field)),
            } for identity in supplemental_name_identities]
            capture = index_row.get("source_full_row_capture", {})
            raw = bytes.fromhex(capture.get("raw_hex", ""))
            if (capture.get("capture_stage") != "static_image_not_runtime_normalized"
                    or capture.get("constructed_from_contiguous_captured_ranges") is not False
                    or len(raw) != COMPONENT_WINDOW_STRIDE
                    or index_row.get("source_full_row_address") != f"0x{COMPONENT_WINDOW_BASE + 18 * COMPONENT_WINDOW_STRIDE:08X}"):
                raise ValueError("validated appearance result-18 capture has unexpected provenance/geometry")
            if 18 not in result_ids:
                supplemental_static_result_ids.append(18)
                result_ids.append(18)
            result18_selector_matches = source_selector_evidence.get(18, [])
            if not result18_selector_matches:
                raise ValueError("profile projection lacks source fallback selector evidence for result18")
            supplemental_windows[18] = {
                "index": 18,
                "address": index_row["source_full_row_address"],
                "raw_hex": raw[:COMPONENT_WINDOW_LENGTH].hex(),
                "capture_provenance": {
                    "source_ref": capture.get("source_ref"),
                    "capture_stage": capture["capture_stage"],
                    "request_selection_status": ("source_selector_link_present"
                                                  if 18 in source_selector_evidence else "not_in_selector_scope"),
                    "source_fallback_selector_evidence": result18_selector_matches,
                    "consumer_window_is_prefix_of_exact_0xFF0_static_read": True,
                    "runtime_normalization": "not_claimed",
                },
            }
    if requested_result_ids is not None:
        if not result_ids:
            # Without a static-row bundle (custom capture paths) fall back to the
            # captured selector-domain results that actually have a component window.
            available = {row.get("index") for row in
                         native.get("skin_component_consumer_prefix_windows", {}).get("entries", [])
                         if isinstance(row, dict)}
            result_ids = [value for value in sorted(source_selector_evidence)
                          if value in available]
        missing = [value for value in requested_result_ids if value not in result_ids]
        if missing:
            raise ValueError(f"requested appearance result ids lack captured rows: {missing}")
        result_ids = requested_result_ids
        # The static-row bundle supplies candidate windows for the whole
        # selector-derived domain; keep the summary's window counts equal to the
        # windows this invocation actually emits instead of the whole bundle.
        scoped = set(result_ids)
        static_full_row_result_ids = [value for value in static_full_row_result_ids
                                      if value in scoped]
        supplemental_static_result_ids = [value for value in supplemental_static_result_ids
                                          if value in scoped]
        supplemental_name_identities = [
            identity for identity in supplemental_name_identities
            if identity.get("source_outer_result_index") in scoped]
    elif not result_ids:
        available = {row.get("index") for row in
                     native.get("skin_component_consumer_prefix_windows", {}).get("entries", [])
                     if isinstance(row, dict)}
        result_ids = [value for value in sorted(source_selector_evidence)
                      if value in available]
    result_ids = sorted(result_ids)
    if not result_ids:
        raise ValueError(
            "no appearance result ids selected; pass --result-ids or --root-profile-requests")
    profile_candidates, candidate_indices = _selector_country_candidates(
        profile_projection, result_ids)
    countries = _country_strings(native, candidate_indices)
    profile_result_ids = sorted({result for row in profile_candidates
                                 for result in row["profile_result_ids"]})
    name_chain = native.get("body_model_name_identity_chains", {})
    if name_chain.get("skin_suffix_offset_bytes") != 0x30:
        raise ValueError("native Name consumer window does not expose the reviewed +0x30 suffix offset")
    name_by_outer = {entry.get("outer_index"): entry for entry in name_chain.get("entries", [])}
    for identity in supplemental_name_identities:
        result_id = identity["source_outer_result_index"]
        normalized = {
            "outer_index": result_id,
            "status": "captured",
            "name_index": identity["source_body_name_index"],
            "name_window_address": identity["source_name_consumer_window_address"],
            "name_window_raw_hex": identity["source_name_consumer_window_raw_hex"],
            "body_stem_at_0": identity["source_body_stem"],
            "skin_suffix_at_48": identity["source_skin_suffix_at_plus_0x30"],
            "identity_evidence_refs": identity["source_identity_evidence_refs"],
            "capture_stage": identity.get("source_capture_stage"),
        }
        existing = name_by_outer.get(result_id)
        if existing:
            same = (
                existing.get("name_index") == normalized.get("name_index")
                and _address(existing.get("name_window_address")) == _address(normalized.get("name_window_address"))
                and bytes.fromhex(existing.get("name_window_raw_hex", "")) == bytes.fromhex(normalized.get("name_window_raw_hex", ""))
                and existing.get("body_stem_at_0") == normalized.get("body_stem_at_0")
                and existing.get("skin_suffix_at_48") == normalized.get("skin_suffix_at_48"))
            if not same:
                raise ValueError(f"static and native Name identity disagree for result {result_id}")
            normalized = {**existing, **normalized}
        name_by_outer[result_id] = normalized
    name_checks = []
    for result_id in result_ids:
        entry = name_by_outer.get(result_id)
        if not entry or entry.get("status") != "captured":
            raise ValueError(f"source result {result_id} lacks a captured Name consumer window")
        suffix = entry.get("skin_suffix_at_48")
        if suffix != "":
            raise ValueError(f"source result {result_id} has a nonempty or unknown Name +0x30 suffix")
        name_check = {"source_profile_result_id": result_id,
                            "name_window_address": f"0x{_address(entry['name_window_address']):08X}",
                            "skin_suffix_offset_bytes": 0x30, "skin_suffix": suffix}
        if result_id in static_full_row_result_ids or result_id in supplemental_static_result_ids:
            provenance = supplemental_windows.get(result_id, {}).get("capture_provenance", {})
            in_selector_scope = result_id in profile_result_ids
            name_check.update({
                "status": ("CAPTURED_STATIC_IDENTITY; NOT_RUNTIME_NORMALIZED; REQUEST_SELECTOR_LINK_PRESENT"
                           if in_selector_scope else
                           "CAPTURED_STATIC_IDENTITY; NOT_RUNTIME_NORMALIZED; NOT_IN_REQUEST_SELECTOR_SCOPE"),
                "source_name_index": entry["name_index"],
                "source_body_stem": entry["body_stem_at_0"],
                "identity_evidence_refs": entry["identity_evidence_refs"],
                "source_fallback_selector_evidence": provenance.get("source_fallback_selector_evidence", []),
                "source_row_capture_stage": entry.get("capture_stage", "static_image_not_runtime_normalized"),
            })
        name_checks.append(name_check)
    component_windows = _component_key_windows(native, result_ids, supplemental_windows)
    special_skin_candidates = _special_skin_key_candidates(
        native, component_windows, profile_candidates, countries,
        bitmap_literals["profile_skin_suffix"], supplemental_name_identities)

    entries: dict[str, list[dict[str, Any]]] = {}
    for archive_info in manifest.get("archives_indexed", []):
        archive = index_archive(Path(archive_info["archive_path"]))
        for entry in archive["entries"]:
            entries.setdefault(entry["filename"].casefold(), []).append({
                **entry, "archive": archive["archive"], "archive_path": archive["archive_path"],
                "archive_version": archive["format_version"]})
    if not entries:
        raise ValueError("CMBS source archive set is empty")

    available_entries = [entry for matches in entries.values() for entry in matches]
    native_mode = tag_context is not None
    native_tags = load_tag_context(tag_context) if native_mode else None
    selection_catalog: dict[str, dict[str, Any]] = {}

    if native_mode:

        def native_lookup(request: str) -> dict[str, Any]:
            """Resolve one logical BMP request in the explicit tag context.

            The same exact request string in the same context always yields the
            same selection, so the catalog doubles as a cache; the native key is
            never case-folded. A resolver refusal stays a diagnosable unresolved
            request instead of falling back to exact-name candidate collection.
            """
            cached = selection_catalog.get(request)
            if cached is not None:
                return cached
            try:
                resolution = resolve_native_asset_variant(request, available_entries, native_tags)
            except (TypeError, ValueError) as exc:
                resolution = {
                    "requested_filename": request, "resolved_filename": request,
                    "status": "NATIVE_SELECTION_ERROR", "evidence": "UNKNOWN",
                    "source_matches": [],
                    "native_filename_selection": {"used_default": None,
                                                  "reason": f"native selection error: {exc}",
                                                  "candidate_keys": []},
                }
            selection_catalog[request] = resolution
            return resolution

        selection_lookup = native_lookup
    else:
        selection_lookup = None

    # Re-running into the same directory overwrites only the exact filenames
    # emitted by this invocation and the JSON manifest; unrelated old files
    # remain untouched.
    output_dir.mkdir(parents=True, exist_ok=True)
    toc_cache: dict[str, list[dict[str, Any]]] = {}
    assets: dict[str, dict[str, Any]] = {}

    def materialize_selected(selected: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Write each actually selected source entry under its logical target."""
        materialized = []
        for candidate in selected:
            selected_match = candidate.get("selected_source_match")
            if not selected_match:
                continue
            request_name = candidate.get("requested_filename") or candidate["source_filename"]
            # The logical request names the target; a tagged source filename is
            # never part of the target path.
            target_filename = PREFIX + (request_name if native_mode else candidate["source_filename"])
            target_path = "textures/" + target_filename
            key = target_filename.casefold()
            asset = assets.get(key)
            if asset is None:
                target = output_dir / target_path
                target.parent.mkdir(parents=True, exist_ok=True)
                payload_size = copy_entry_to(selected_match, target, toc_cache)
                asset = {"source_filename": candidate["source_filename"],
                         "source_entry": selected_match,
                         "target_filename": target_filename,
                         "target_path": target_path,
                         "size_bytes": payload_size,
                         "status": "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"}
                if native_mode:
                    asset["requested_filename"] = request_name
                    asset["native_tag_context"] = list(native_tags or [])
                assets[key] = asset
            elif native_mode:
                # The Windows target is case-folded but a native request key is
                # not: two different actual entries must never merge silently.
                identity = ("archive_path", "offset", "size", "virtual_path", "filename")
                if any(asset["source_entry"].get(field) != selected_match.get(field)
                       for field in identity):
                    raise TextureTargetCollision(
                        "texture target collision for "
                        f"{target_filename!r}: {asset['source_entry'].get('archive_path')}::"
                        f"{asset['source_entry'].get('virtual_path')} offset "
                        f"{asset['source_entry'].get('offset')} vs "
                        f"{selected_match.get('archive_path')}::{selected_match.get('virtual_path')} "
                        f"offset {selected_match.get('offset')}")
            materialized.append({**candidate, "target_asset_ref": asset["target_path"]})
        return materialized

    candidate_sets = []
    special_by_result = {row["source_profile_result_id"]: row for row in special_skin_candidates}
    for component in component_windows:
        bitmap_key_results = []
        for key_row in component["bitmap_key_candidates"]:
            key = key_row["source_value"]
            source_candidate_names: set[str] = set()

            def record_variant(name: str) -> None:
                source_candidate_names.add(name)

            selected, missing = _bitmap_candidates(
                key, entries, record_variant, selection_lookup=selection_lookup)
            materialized_candidates = materialize_selected(selected)
            bitmap_key_results.append({
                **key_row,
                "bitmap_extension": bitmap_literals["extension"],
                "native_companion_suffixes": [bitmap_literals["specular_suffix"],
                                               bitmap_literals["normal_suffix"]],
                "candidate_lookup_names": sorted(source_candidate_names, key=str.casefold),
                "selected_archive_candidates": materialized_candidates,
                "missing_base_requirement": missing,
                "runtime_bitmap_winner": "UNKNOWN",
            })
        attachment_override_results = []
        for override_input in component["attachment_override_input_candidates"]:
            key = override_input["source_value"]
            source_candidate_names: set[str] = set()

            def record_override_variant(name: str) -> None:
                source_candidate_names.add(name)

            selected, missing = _bitmap_candidates(
                key, entries, record_override_variant, selection_lookup=selection_lookup)
            materialized_candidates = materialize_selected(selected)
            attachment_override_results.append({
                **override_input,
                "candidate_enumeration": override_consumer,
                "candidate_set_semantics": override_consumer["candidate_set_semantics"],
                "bitmap_extension": bitmap_literals["extension"],
                "native_companion_suffixes": [bitmap_literals["specular_suffix"],
                                               bitmap_literals["normal_suffix"]],
                "candidate_lookup_names": sorted(source_candidate_names, key=str.casefold),
                "selected_archive_candidates": materialized_candidates,
                "missing_base_requirement": missing,
                "runtime_branch_selected": "UNKNOWN",
                "runtime_bitmap_winner": "UNKNOWN",
            })
        special_branch = special_by_result[component["source_profile_result_id"]]
        special_materialized = []
        for key_candidate in special_branch["key_candidates"]:
            key = key_candidate["generated_bitmap_key_candidate"]
            source_candidate_names: set[str] = set()

            def record_special_variant(name: str) -> None:
                source_candidate_names.add(name)

            selected, missing = _bitmap_candidates(
                key, entries, record_special_variant, selection_lookup=selection_lookup)
            materialized_candidates = materialize_selected(selected)
            special_materialized.append({
                **key_candidate,
                "bitmap_extension": bitmap_literals["extension"],
                "native_companion_suffixes": [bitmap_literals["specular_suffix"],
                                               bitmap_literals["normal_suffix"]],
                "candidate_lookup_names": sorted(source_candidate_names, key=str.casefold),
                "selected_archive_candidates": materialized_candidates,
                "missing_base_requirement": missing,
                "runtime_bitmap_winner": "UNKNOWN",
            })

        component_raw = bytes.fromhex(component["consumer_window_raw_hex"])
        conditional_branches = [
            {"compare_literal": "placeholder skin", "literal_address": "0x00BAADD0",
             "literal_length_bytes": 16, "selected_key_source_offset_bytes": None,
             "candidate_key_refs": [row.get("generated_bitmap_key_candidate")
                                     for row in special_branch["key_candidates"]],
             "candidate_scope_status": special_branch.get(
                 "special_country_key_scope_status",
                 "REQUEST_SELECTOR_COUNTRY_CANDIDATES_ONLY; runtime selection unresolved"),
             "meaning": "country/Name-suffix/-soldier-skin key builder", "runtime_selected": "UNKNOWN"},
            {"compare_literal": "placeholder boots", "literal_address": "0x00BAADF4",
             "literal_length_bytes": 17, "selected_key_source_offset_bytes": 0x4C,
             "selected_key_candidate": next((row["source_value"] for row in component["bitmap_key_candidates"]
                                              if row["source_offset_bytes"] == 0x4C), None),
             "meaning": "component consumer window +0x4C string", "runtime_selected": "UNKNOWN"},
            {"compare_literal": "placeholder headset", "literal_address": "0x00BAADA4",
             "literal_length_bytes": 19, "selected_key_source_offset_bytes": 0x10C,
             "selected_key_candidate": _raw_cstring(component_raw, 0x10C),
             "meaning": "component consumer window +0x10C optional string; empty means no bitmap key",
             "runtime_selected": "UNKNOWN"},
            {"compare_literal": "all other values", "literal_address": None,
             "selected_key_source_offset_bytes": 0x0C,
             "selected_key_candidate": next((row["source_value"] for row in component["bitmap_key_candidates"]
                                              if row["source_offset_bytes"] == 0x0C), None),
             "meaning": "component consumer window +0x0C default string", "runtime_selected": "UNKNOWN"},
        ]
        candidate_sets.append({
            **component,
            "bitmap_key_results": bitmap_key_results,
            "conditional_component_branches": conditional_branches,
            "special_profile_skin_key_candidates": special_materialized,
            "conditional_attachment_override_bitmap_candidates": attachment_override_results,
            "possible_country_index_candidates": sorted({
                row["country_index_candidate"] for row in profile_candidates
                if component["source_profile_result_id"] in row["profile_result_ids"]}),
            "special_profile_skin_suffix_literal": bitmap_literals["profile_skin_suffix"],
            "special_country_skin_key_status": "CANDIDATES_BUILT_FROM_EXACT_COMPARE_LITERAL_AND_NAME_WINDOW; runtime branch selection unknown",
            "runtime_bitmap_winner": "UNKNOWN; profile predicates and branch-input selection are unresolved",
        })

    native_selections = [_native_selection_summary(request, selection_catalog[request])
                         for request in selection_catalog]
    unresolved_selections = [row for row in native_selections
                             if not row["selected_source_filename"]]
    if native_mode:
        variant_scope = {
            "catalog_entries": len(available_entries),
            "archives": len(manifest.get("archives_indexed", [])),
            "filename_candidates_only": False,
            "native_key_and_ranking_reproduced": True,
            "tagged_candidates_materialized": False,
            "active_tags": list(native_tags or []),
            "selection_scope": ("provided ordered BMP tag context only; not a runtime scene snapshot "
                                "and not a runtime winner"),
            "selection": ("every logical personnel BMP request went through the native filename selector "
                          "for the supplied ordered tag context; the selected archive entry is "
                          "materialized under the logical target name"),
        }
    else:
        variant_scope = {
            "catalog_entries": len(available_entries),
            "archives": len(manifest.get("archives_indexed", [])),
            "filename_candidates_only": True,
            "native_key_and_ranking_reproduced": False,
            "tagged_candidates_materialized": False,
            "active_tags": None,
            "tagged_collection": ("none; this path collects exact-name candidates only and does not "
                                  "enumerate or select tagged variants"),
        }

    result = {
        "schema": "aio.cmx2.cmbs.personnel-skin-assets.wave57.v1",
        "source_title": "CMBS",
        "target_host": "CMSF2",
        "source_profile_definition_indices": sorted({ref["source_profile_definition_index"]
                                                     for row in profile_candidates
                                                     for ref in row.get("selector_refs", [])}),
        "requested_appearance_result_ids": list(result_ids),
        "request_selection": {
            "mode": "explicit_result_ids" if requested_result_ids is not None else "selector_derived_domain",
            "result_ids": list(result_ids),
            "source": "caller-supplied result ids" if requested_result_ids is not None
                      else "captured selector rows and the appearance static-row bundle",
        },
        "runtime_ready": False,
        "native_evidence_ref": str(native_path),
        "host_native_evidence_ref": str(host_native_path),
        "attachment_override_consumer_evidence": override_consumer,
        "profile_projection_ref": str(profile_path),
        "source_resource_manifest_ref": str(manifest_path),
        "supplemental_static_appearance_result_ids": supplemental_static_result_ids,
        "static_full_row_appearance_result_ids": static_full_row_result_ids,
        "country_inputs": profile_candidates,
        "country_string_candidates": countries,
        "name_suffix_checks": name_checks,
        "component_key_candidate_sets": candidate_sets,
        "materialized_assets": sorted(assets.values(), key=lambda item: item["source_filename"].casefold()),
        "bitmap_selection_mode": "native_tag_context" if native_mode else "collect_all_candidates",
        "native_tag_context": list(native_tags) if native_mode else None,
        "native_tag_context_path": str(tag_context) if native_mode else None,
        "native_filename_selections": native_selections,
        "resource_variant_scope": variant_scope,
        "summary": {
            "request_first_predicate_country_candidates": candidate_indices,
            "profile_result_component_windows": len(profile_result_ids),
            "supplemental_static_component_windows": len(supplemental_static_result_ids),
            "static_full_row_component_windows": len(static_full_row_result_ids),
            "component_key_candidate_windows_total": len(component_windows),
            "direct_bitmap_key_candidates": sum(len(item["bitmap_key_candidates"]) for item in component_windows),
            "conditional_attachment_override_key_candidates": sum(
                len(item["attachment_override_input_candidates"]) for item in component_windows),
            "conditional_attachment_override_materialized_candidates": sum(
                len(candidate["selected_archive_candidates"])
                for component in candidate_sets
                for candidate in component.get("conditional_attachment_override_bitmap_candidates", [])),
            "special_profile_skin_key_candidates": sum(
                len(item["key_candidates"]) for item in special_skin_candidates),
            "source_selector_references": sum(
                len(item["capture_provenance"].get("source_fallback_selector_evidence", []))
                for item in component_windows),
            "bitmap_key_candidate_inputs_total": sum(len(item["bitmap_key_candidates"])
                                                     for item in component_windows),
            "attachment_override_key_candidate_inputs_total": sum(
                len(item["attachment_override_input_candidates"]) for item in component_windows),
            "special_skin_key_candidate_inputs_total": sum(len(item["key_candidates"])
                                                           for item in special_skin_candidates),
            "distinct_materialized_source_bitmaps": len(assets),
            "runtime_winner_selected": False,
            "host_skin_binding_emitted": False,
            "complete_skin_profiles_emitted": 0,
        },
        "limits": [
            "Country values are candidate inputs from the first predicate of the captured selector rows whose result is requested, not observed live unit values.",
            "Other profile predicates and the active selector result are not resolved by this asset collector.",
            "For material keys, the emitted base/numbered bitmap entries are a source candidate superset, not a complete live candidate sequence; the runtime winner is unresolved.",
            "Target texture names are isolated source aliases; no runtime lookup or host skin binding is emitted.",
            "The direct FF0 key fields are conditional component candidates read by FUN_006A8640; their runtime branch winners are unresolved.",
            "The +0x8C/+0xCC strings are conditional headgear/chinstrap material keys passed by FUN_00640C60 to FUN_00640A70; they are enumerated and materialized through the native bitmap-candidate path, but attachment-label activation and runtime winners remain unknown.",
            "Both titles have parallel base-first/numbered candidate helpers, but separate dynamic-cap globals/getters: source DAT_00D7C460/FUN_00644D90 and host DAT_00E598C0/FUN_0063D4A0. Their runtime values are unknown, so no claim is made about the actual live candidate limit or source/host asset identity.",
            "The three exact placeholder compare branches and country special-key candidates are represented, but runtime input selection among them remains unresolved.",
            "Missing assets retain the native lookup key and do not imply the native 2x2 fallback is active.",
            "Exact static-image appearance rows add direct and conditional attachment component-key candidates plus separately validated Name identity windows; they are not runtime-normalized, and special-country keys are built only from the first-predicate country values of the captured selector rows that select a requested result.",
        ],
    }
    if native_mode:
        if unresolved_selections:
            result["unresolved_bitmap_requests"] = unresolved_selections
        result["limits"].append(
            "Bitmap dependencies were selected by the native filename selector for the supplied explicit "
            "ordered tag context; runtime active tags, the profile/branch predicates, the numbered-bitmap "
            "cap and the runtime winner remain unresolved.")
    (output_dir / "personnel_skin_assets.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--native-capture", type=Path, default=DEFAULT_NATIVE)
    parser.add_argument("--host-native-capture", type=Path, default=DEFAULT_HOST_NATIVE)
    parser.add_argument("--profile-projection", type=Path, default=DEFAULT_PROFILE)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--tag-context", type=Path, metavar="JSON_PATH",
                        help="explicit ordered JSON array of active tag strings, possibly []; resolves "
                             "every logical BMP request through the native filename selector instead of "
                             "collecting exact-name candidates only")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--root-profile-requests", type=Path, metavar="JSON_PATH",
                       help="this run's resolved root profile-request batch; the catalog then covers "
                            "exactly the appearance result ids it resolved")
    scope.add_argument("--result-ids", metavar="CSV",
                       help="comma-separated appearance result ids to cover instead of the full domain")
    args = parser.parse_args()
    result_ids = None
    if args.result_ids:
        try:
            result_ids = [int(value) for value in args.result_ids.split(",") if value.strip()]
        except ValueError as exc:
            parser.error(f"--result-ids must be comma-separated integers: {exc}")
    if args.root_profile_requests:
        try:
            result_ids = request_result_ids(read_json(args.root_profile_requests),
                                            str(args.root_profile_requests))
        except (OSError, ValueError) as exc:
            parser.error(f"refused: {exc}")
    try:
        result = materialize(args.manifest, args.native_capture, args.profile_projection,
                             args.output, args.host_native_capture, tag_context=args.tag_context,
                             result_ids=result_ids)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    print(json.dumps(result["summary"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
