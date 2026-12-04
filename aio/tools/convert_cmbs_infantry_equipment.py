#!/usr/bin/env python3
"""Materialize native CMBS infantry equipment references without inventing host IDs.

The output follows the analyzed FUN_006BD100 -> FUN_0070B5E0 source path. It
captures only the exact HeavyWeapon and Support rows indexed by reachable
templates, projects the smallarm fields consumed on that path, and applies the
source Ammo replacement helper when its two positional contexts are supplied.
Cross-title record conversion remains explicitly unresolved.
"""

from __future__ import annotations

import argparse
import copy
import json
import struct
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener

from ammo_context import translate_source_request
from export_ammo_records import load_table


SOURCE_PROGRAM = "/cmbs_unpacked.exe"
SOURCE_HW_ROW_BASE = 0x00BFA8B0
SOURCE_HW_STRIDE = 0x2D8
SOURCE_HW_LEGACY_WINDOW_BASE = 0x00BFAA0C
SOURCE_HW_LEGACY_WINDOW_OFFSET = 0x15C
SOURCE_HW_NATIVE_CAPTURE = Path("aio/analysis/porting_wave55_native_cmbs.json")
SOURCE_SUPPORT_BASE = 0x00A9D494
SOURCE_SUPPORT_STRIDE = 0x228
SOURCE_HW_REMAP_BASE = 0x00A9B60C
SOURCE_HW_REMAP_STRIDE = 0x0C
SOURCE_HW_INVENTORY_BASE = 0x00BFA8CC
SOURCE_SMALLARM_BASE = 0x00BF6180
SOURCE_SMALLARM_STRIDE = 0x2A4
HOST_SMALLARM_BASE = 0x00C12390
HOST_SMALLARM_STRIDE = 0x1CC
SMALLARM_NESTED_KEY_EVIDENCE = Path("aio/analysis/porting_wave33_smallarm_evidence.json")
SMALLARM_NESTED_REVIEW_EVIDENCE = Path("aio/analysis/porting_wave34_smallarm_evidence.json")
WAVE33_SMALLARM_NESTED_KEY_MAP = {70: 70, 71: 71, 76: 76, 79: 79}
EVIDENCE = {
    "native_emitter": {"program": SOURCE_PROGRAM, "function": "FUN_006BD100", "address": "0x006BD100"},
    "native_consumer": {"program": SOURCE_PROGRAM, "function": "FUN_0070B5E0", "address": "0x0070B5E0"},
    "selector_resolver": {"program": SOURCE_PROGRAM, "function": "FUN_005BCB40", "address": "0x005BCB40"},
    "heavyweapon_physical_rows": {
        "capture": "analysis/porting_wave55_native_cmbs.json#primary_native_key_reader_rows",
        "row_origin": "0x00BFA8B0",
        "row_stride_bytes": 0x2D8,
        "legacy_consumer_window_origin": "0x00BFAA0C",
        "legacy_consumer_window_offset_bytes": 0x15C,
    },
    "smallarm_reference": "analysis/porting_wave27_formations_infantry.md",
    "smallarm_aggregate_scalar_pair": "analysis/porting_wave31_infantry_smallarm.md",
    "smallarm_aggregate_native_evidence": "analysis/porting_wave31_infantry_smallarm_evidence.json",
    "ammo_context": "analysis/porting_wave28_ammo_replacement_listing.json",
}


def _u32(raw: list[int], offset: int) -> int:
    if offset < 0 or offset + 4 > len(raw):
        raise ValueError(f"DWORD read {offset:#x} exceeds captured slice")
    return int.from_bytes(bytes(raw[offset:offset + 4]), "little")


def _read_exact(opener: Any, base_url: str, address: int, length: int, program: str) -> bytes:
    query = urlencode({"program": program, "address": hex(address), "length": str(length)})
    with opener.open(f"{base_url.rstrip('/')}/read_memory?{query}", timeout=30) as response:
        data = json.load(response)
    raw = data.get("data")
    if (data.get("program") != program.lstrip("/") or
            int(data.get("address", "-1"), 16) != address or
            not isinstance(raw, list) or len(raw) != length):
        raise ValueError(f"Ghidra did not return the exact {length:#x}-byte slice at {address:#010x} in {program}")
    return bytes(raw)


def _capture_rows(base_url: str, indices: set[int], table_base: int, stride: int,
                  program: str, capture_length: int | None = None) -> dict[str, bytes]:
    opener = build_opener(ProxyHandler({}))
    result: dict[str, bytes] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        read_length = stride if capture_length is None else capture_length
        futures = {pool.submit(_read_exact, opener, base_url, table_base + index * stride,
                               read_length, program): index for index in sorted(indices)}
        for future in as_completed(futures):
            index = futures[future]
            result[str(index)] = future.result()
    return result


def _inventory_ammo_pairs(raw: bytes, start: int, slots: int, stop_on: str) -> list[dict[str, int]]:
    """Decode only pairs proven by FUN_006BD420; preserve its ID-sentinel rule."""
    if start < 0 or start + slots * 8 > len(raw):
        raise ValueError("native inventory Ammo pair range exceeds its exact source slice")
    pairs = []
    for slot in range(slots):
        offset = start + slot * 8
        packet_id = _u32(list(raw), offset)
        count = int.from_bytes(raw[offset + 4:offset + 8], "little", signed=True)
        if stop_on == "packet_id_zero" and packet_id == 0:
            break
        pairs.append({"slot": slot, "packet_id": packet_id, "signed_count": count,
                      "packet_id_offset_bytes": offset, "count_offset_bytes": offset + 4})
    return pairs


def _resolve_inventory_selector(selector: int, remap_rows: dict[str, bytes]) -> list[dict[str, Any]]:
    if selector == 0:
        return []
    if selector <= 0x38:
        return [{"source_heavyweapon_id": selector, "origin": "direct_resolved_selector"}]
    if selector <= 0x3E:
        raw = remap_rows.get(str(selector))
        if raw is None:
            raise ValueError(f"missing exact selector remap row {selector}")
        first, second = _u32(list(raw), 0), _u32(list(raw), 4)
        result = [{"source_heavyweapon_id": value, "origin": origin}
                  for value, origin in ((first, "remap_first_dword"), (second, "remap_second_dword")) if value]
        return result
    return [{"source_heavyweapon_id": None, "origin": "alias_resolution_unclosed",
             "selector": selector}]


def _parse_approved_mapping(raw_map: Any, name: str) -> dict[int, int]:
    if not isinstance(raw_map, dict):
        raise ValueError(f"{name} must be a JSON object")
    parsed: dict[int, int] = {}
    for source_key, target_id in raw_map.items():
        if not isinstance(source_key, str) or not source_key.isdecimal():
            raise ValueError(f"{name} source keys must be canonical positive decimal strings")
        source_id = int(source_key)
        if source_id <= 0 or str(source_id) != source_key:
            raise ValueError(f"{name} source keys must be canonical positive decimal strings")
        if type(target_id) is not int or target_id <= 0:
            raise ValueError(f"{name} target IDs must be positive JSON integers")
        parsed[source_id] = target_id
    return parsed


def _load_counter_category_mapping(path: Path) -> tuple[dict[int, int], str]:
    """Load the exact Wave31 UI counter-view mapping, not Ammo row identities."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    if (doc.get("schema") != "aio.cmbs.ammo-counter-projection.v1" or
            doc.get("source_title") != "CMBS" or doc.get("target_title") != "CMSF2"):
        raise ValueError("counter map must be the generated CMBS-to-CMSF2 Wave31 counter projection")
    mapping = doc.get("counter_domain", {}).get("mappings")
    if not isinstance(mapping, dict):
        raise ValueError("counter projection has no counter_domain.mappings object")
    parsed: dict[int, int] = {}
    for source_key, target_id in mapping.items():
        if not isinstance(source_key, str) or not source_key.isdecimal() or str(int(source_key)) != source_key:
            raise ValueError("counter map source categories must be canonical nonnegative decimal strings")
        source_id = int(source_key)
        if type(target_id) is not int or not 0 <= target_id < 0x26:
            raise ValueError("counter map targets must be CMSF2 category integers 0..37")
        parsed[source_id] = target_id
    if parsed.get(0) != 0:
        raise ValueError("counter map must preserve the evidenced zero category")
    return parsed, "db/derived/equipment/cmbs_ammo_counters_wave31.json#counter_domain.mappings"


def _load_smallarm_nested_key_mapping(path: Path,
                                      review_path: Path = SMALLARM_NESTED_REVIEW_EVIDENCE) -> tuple[dict[int, int], str]:
    """Load same-key candidates for the four captures; they are not writable projections."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    if (doc.get("schema") != "aio.cmx2.wave33.smallarm-nested-key-evidence.v1" or
            doc.get("programs") != {"source": SOURCE_PROGRAM, "host": "/CM Shock Force 2.exe"}):
        raise ValueError("nested-key evidence must be the Wave33 CMBS/CMSF2 Ghidra capture")
    source_rows = doc.get("source_reachable_keys")
    host_rows = doc.get("paired_host_key_rows")
    expected_keys = {"70", "71", "76", "79"}
    if not isinstance(source_rows, dict) or set(source_rows) != expected_keys or not isinstance(host_rows, dict):
        raise ValueError("nested-key evidence must contain exactly source keys 70, 71, 76 and 79")
    mapping: dict[int, int] = {}
    for key in sorted(expected_keys, key=int):
        source = source_rows[key]
        host = host_rows.get(key)
        if not isinstance(source, dict) or not isinstance(host, dict):
            raise ValueError(f"nested-key evidence lacks paired row {key}")
        source_primary, host_primary = source.get("primary", {}), host.get("primary", {})
        source_secondary, host_secondary = source.get("secondary", {}), host.get("secondary", {})
        source_key, host_key = int(key), int(key)
        source_index, host_index = source.get("secondary_index"), host.get("secondary_index")
        expected_addresses = (
            (source_primary, SOURCE_PROGRAM.lstrip("/"), 0x00B9449C + source_key * 0x10),
            (host_primary, "/CM Shock Force 2.exe".lstrip("/"), 0x00B8F8FC + host_key * 0x10),
            (source_secondary, SOURCE_PROGRAM.lstrip("/"), 0x00A9BD0C + source_index * 0x24 if type(source_index) is int else -1),
            (host_secondary, "/CM Shock Force 2.exe".lstrip("/"), 0x00ADD78C + host_index * 0x24 if type(host_index) is int else -1),
        )
        if any(span.get("program") != program or int(span.get("address", "-1"), 16) != address
               for span, program, address in expected_addresses):
            raise ValueError(f"nested-key evidence address provenance does not match key {key}")
        if (source_primary.get("length") != 0x10 or host_primary.get("length") != 0x10 or
                source_primary.get("raw_hex") != host_primary.get("raw_hex") or
                int.from_bytes(bytes.fromhex(source_primary.get("raw_hex", ""))[:4], "little") != source.get("secondary_index") or
                source.get("secondary_index") != host.get("secondary_index") or
                source_secondary.get("length") != 0x24 or host_secondary.get("length") != 0x24 or
                source_secondary.get("raw_hex") != host_secondary.get("raw_hex")):
            raise ValueError(f"nested-key evidence no longer proves paired exact spans for key {key}")
        mapping[int(key)] = int(key)
    if mapping != WAVE33_SMALLARM_NESTED_KEY_MAP:
        raise ValueError("nested-key evidence did not produce the bounded Wave33 mapping")
    review = json.loads(review_path.read_text(encoding="utf-8"))
    expected_pairs = {
        ("FUN_005be0e0", "FUN_005b7eb0"),
        ("UNOWNED_005bf4d6", "FUN_005b9250"),
        ("FUN_005bfd10", "FUN_005b9a60"),
        ("UNOWNED_005c2080", "FUN_005bbd50"),
        ("FUN_006b8190", "FUN_006b0270"),
        ("FUN_006b82b0", "FUN_006b0390"),
        ("FUN_006c06c0", "FUN_006b8470"),
        ("FUN_0076ccf0", "FUN_00765080"),
    }
    if (review.get("schema") != "aio.cmx2.wave34.smallarm-nested-consumer-review.v1" or
            review.get("programs") != {"source": SOURCE_PROGRAM, "host": "/CM Shock Force 2.exe"} or
            review.get("lookup_key_map_scope") != "candidate_only_captured_keys_70_71_76_79" or
            review.get("requires_remaining_consumers_review") is not True or
            review.get("direct_reference_counts") != {"source_primary": 16, "source_secondary": 12,
                                                       "host_primary": 16, "host_secondary": 12}):
        raise ValueError("nested-key review evidence is missing or has changed")
    actual_pairs = {(item.get("source"), item.get("host")) for item in review.get("reviewed_consumers", [])}
    if actual_pairs != expected_pairs:
        raise ValueError("nested-key review does not cover the eight paired direct-reference paths")
    review_keys = review.get("resolved_key_chain")
    if not isinstance(review_keys, dict) or set(review_keys) != {"70", "71", "76", "79"}:
        raise ValueError("nested-key review lacks the exact four resolved key chains")
    for key, expected in {"70": (0, 0), "71": (4, 0), "76": (17, 2), "79": (20, 5)}.items():
        entry = review_keys[key]
        if (entry.get("primary_first_dword") != expected[0] or
                entry.get("secondary_first_dword") != expected[1] or
                entry.get("host_primary_first_dword") != expected[0] or
                entry.get("host_secondary_first_dword") != expected[1]):
            raise ValueError(f"nested-key review chain no longer matches for key {key}")
    return mapping, (f"{path.as_posix()}#source_reachable_keys/paired_host_key_rows;"
                     f"{review_path.as_posix()}#reviewed_consumers/resolved_key_chain")


def convert_d40_consumed_fields(source_raw: bytes, ammo_rows: dict[int, bytes],
                                context_limit_a: int | None = None,
                                context_limit_b: int | None = None,
                                approved_ammo_map: dict[int, int] | None = None,
                                approved_smallarm_map: dict[int, int] | None = None,
                                approved_heavyweapon_map: dict[int, int] | None = None,
                                remap_rows: dict[str, bytes] | None = None,
                                smallarm_class_targets: dict[str, dict[str, Any]] | None = None
                                ) -> dict[str, Any]:
    """Project the d40 fields with source/host paired consumer evidence.

    This is deliberately a field projection, not a synthesized 0x40 record:
    host bytes outside the paired, understood fields are not filled from a
    template or with defaults.
    """
    if len(source_raw) != 0x40:
        raise ValueError("CMBS d40 consumer slice must be exactly 0x40 bytes")
    ammo_map = approved_ammo_map or {}
    smallarm_map = approved_smallarm_map or {}
    hw_map = approved_heavyweapon_map or {}
    remap_rows = remap_rows or {}
    loader_slots = []
    for request in _inventory_ammo_pairs(source_raw, 0, 3, "unused"):
        # FUN_006AA820 stops on count < 1 (the inventory consumer below stops
        # on packet ID == 0); these are intentionally separate predicates.
        if request["signed_count"] < 1:
            break
        resolved = translate_source_request(ammo_rows, request["packet_id"],
                                            context_limit_a, context_limit_b, ammo_map)
        source_resolution = dict(resolved)
        if source_resolution.get("final_source_ammo_id") is not None and source_resolution["status"] == "UNMAPPED":
            source_resolution["status"] = "SOURCE_RESOLVED"
        loader_slots.append({**request, "source_resolution": source_resolution,
                             "host_translation_status": resolved["status"],
                             "host_packet_id": resolved.get("host_ammo_id"),
                             "host_status": resolved["status"],
                             "target_slice_offsets": {"packet_id": request["packet_id_offset_bytes"],
                                                      "count": request["count_offset_bytes"]}})
    source_class = _u32(list(source_raw), 0x18)
    class_target = (smallarm_class_targets or {}).get(str(source_class)) if source_class else None
    target_class = class_target.get("target_smallarm_id") if class_target else None
    host_class = (target_class if target_class is not None
                  else (smallarm_map.get(source_class) if source_class else None))
    target_kind = (class_target.get("target_kind") if class_target is not None and target_class is not None
                   else ("native" if host_class is not None else None))
    source_selector = _u32(list(source_raw), 0x34)
    selector_candidates = _resolve_inventory_selector(source_selector, remap_rows)
    host_selector_candidates = []
    for candidate in selector_candidates:
        source_id = candidate.get("source_heavyweapon_id")
        target_id = hw_map.get(source_id) if source_id is not None else None
        host_selector_candidates.append({**candidate,
                                         "host_heavyweapon_id": target_id,
                                         "host_selector_id": None,
                                         "status": ("TARGET_HEAVYWEAPON_ID_RESOLVED_SELECTOR_ENCODING_UNRESOLVED" if target_id is not None else
                                                    "UNMAPPED" if source_id is not None else "ALIAS_UNRESOLVED")})
    return {
        "source_program": SOURCE_PROGRAM,
        "source_d40_raw_hex": source_raw.hex(),
        "paired_host_consumer": {"program": "/CM Shock Force 2.exe",
                                  "function": "FUN_006A2C10",
                                  "slice_base": "0x00B23EC4", "stride_bytes": 0x40},
        "ammo_packet_fields": {
            "source_consumer": "CMBS FUN_006AA820; source d40 +0/+4,+8/+0xC,+0x10/+0x14; stops when signed count < 1",
            "host_consumer": "CMSF2 FUN_006A2C10; same pair slots; host applies its own faction scale and +0.25 after source base count",
            "slots": loader_slots,
            "status": ("NO_ACTIVE_PACKET_SLOTS" if not loader_slots else
                       "HOST_PACKET_FIELDS_PROJECTED" if all(x["host_status"] == "HOST_RESOLVED" for x in loader_slots) else
                       "DEPENDENCIES_UNRESOLVED"),
        },
        "smallarm_class_field": {"source_offset": 0x18, "host_projection_offset": 0x18,
                                 "source_smallarm_id": source_class,
                                 "host_smallarm_id": host_class,
                                 "host_smallarm_target_kind": target_kind,
                                 "union_row_index": (class_target or {}).get("union_row_index"),
                                 "status": "ZERO_SOURCE_CLASS" if source_class == 0 else
                                          "HOST_RESOLVED" if host_class is not None else "UNMAPPED",
                                 "inventory_weather_candidate": ({"effective_source_smallarm_id": 0x0F,
                                                                    "host_smallarm_id": smallarm_map.get(0x0F),
                                                                    "status": "HOST_RESOLVED" if 0x0F in smallarm_map else "CONDITIONAL_UNMAPPED"}
                                                                   if source_class == 0x1C else None),
                                 "evidence": ("CMBS FUN_006BD100 reads d40+0x18; FUN_006BD420 has a conditional "
                                              "0x1C weather path resolving to 0x0F. The target id comes from the "
                                              "smallarm records class target (native reuse or dense union tail); "
                                              "the host emitter bound must be raised to the union entry count.")},
        "heavyweapon_selector_field": {"source_offset": 0x34, "source_selector": source_selector,
                                        "resolved_source_candidates": selector_candidates,
                                        "host_candidates": host_selector_candidates,
                                        "host_selector_id": None,
                                        "status": "ZERO_SENTINEL" if not source_selector else
                                                 "TARGET_HEAVYWEAPON_ID_RESOLVED_SELECTOR_ENCODING_UNRESOLVED" if host_selector_candidates and all(x["status"] == "TARGET_HEAVYWEAPON_ID_RESOLVED_SELECTOR_ENCODING_UNRESOLVED" for x in host_selector_candidates) else "UNMAPPED_OR_ALIAS_UNRESOLVED",
                                        "evidence": "CMBS FUN_006BD100/FUN_006BD420 resolve d40+0x34; CMSF2 FUN_006A3470 consumes host d40+0x34/+0x38 via a separate resolver; selector domains are not interchangeable without map."},
        "record_status": "PARTIAL_CONSUMED_FIELD_PROJECTION",
        "unconverted_source_bytes": [{"start": 0x1C, "end_exclusive": 0x34,
                                       "status": "OPAQUE_NOT_EMITTED"},
                                      {"start": 0x38, "end_exclusive": 0x40,
                                       "status": "OPAQUE_NOT_EMITTED"}],
        "runtime_ready": False,
    }


def _smallarm_native_fields(raw: list[int]) -> dict[str, Any]:
    if len(raw) != 0x2A4:
        raise ValueError("CMBS smallarm rows must be exact 0x2A4-byte captures")
    return {
        "consumer_float_plus_0_hex": bytes(raw[:4]).hex(),
        "kind1_gate_plus_0x15c": raw[0x15C],
        "native_consumers": [
            "FUN_0070B5E0 reads float at +0 for a kind=1 emitted pair",
            "FUN_006BD100 gates kind=1 emission with byte at +0x15C",
        ],
    }


def project_smallarm_kind1_fields(source_smallarm_id: int, source_raw: bytes,
                                 host_smallarm_id: int | None = None,
                                 approval_evidence: str | None = None,
                                 approved_ammo_map: dict[int, int] | None = None,
                                 ammo_mapping_evidence: str | None = None,
                                 approved_counter_category_map: dict[int, int] | None = None,
                                 counter_mapping_evidence: str | None = None,
                                 exact_nested_key_map: dict[int, int] | None = None,
                                 nested_key_mapping_evidence: str | None = None) -> dict[str, Any]:
    """Project paired kind-1 fields and the shared counter-category vector key.

    This produces sparse field writes only. It never constructs a host row or
    assigns identity without an explicit caller-supplied mapping. The legacy
    approved_ammo_map arguments are retained for call compatibility but do
    not apply to smallarm +0x154, which is a counter-category key.
    """
    if type(source_smallarm_id) is not int or not 1 <= source_smallarm_id <= 0x1A:
        raise ValueError("source_smallarm_id must be in the proven direct-emitter range 1..0x1A")
    if not isinstance(source_raw, bytes) or len(source_raw) != SOURCE_SMALLARM_STRIDE:
        raise ValueError("source_raw must be an exact CMBS 0x2A4-byte smallarm row")
    if host_smallarm_id is not None:
        if type(host_smallarm_id) is not int or not 1 <= host_smallarm_id <= 0x1E:
            raise ValueError("host_smallarm_id must be in the proven direct-emitter range 1..0x1E")
        if not isinstance(approval_evidence, str) or not approval_evidence.strip():
            raise ValueError("a mapped host_smallarm_id requires explicit approval_evidence")
    counter_category = struct.unpack_from("<I", source_raw, 0x154)[0]
    host_counter_category: int | None = None
    counter_status = "COUNTER_CATEGORY_UNMAPPED"
    counter_map = approved_counter_category_map or {}
    if counter_category in counter_map:
        candidate = counter_map[counter_category]
        if type(candidate) is not int or not 0 <= candidate < 0x26:
            raise ValueError("counter-category targets must be in the evidenced CMSF2 category range 0..37")
        if not isinstance(counter_mapping_evidence, str) or not counter_mapping_evidence.strip():
            raise ValueError("a mapped smallarm +0x154 counter category requires counter_mapping_evidence")
        host_counter_category = candidate
        counter_status = "EXACT_COUNTER_VIEW_MAPPING"
    elif counter_category == 0:
        # Wave31's paired counter view explicitly maps the zero category to zero.
        host_counter_category = 0
        counter_status = "ZERO_COUNTER_CATEGORY_PRESERVED"
    nested_key = struct.unpack_from("<I", source_raw, 0x14)[0]
    nested_map = exact_nested_key_map or {}
    if any(source_key not in WAVE33_SMALLARM_NESTED_KEY_MAP or
           target_key != WAVE33_SMALLARM_NESTED_KEY_MAP[source_key]
           for source_key, target_key in nested_map.items()):
        raise ValueError("nested-key map may contain only the exact Wave33 key-row matches")
    target_nested_key = nested_map.get(nested_key)
    if target_nested_key is not None:
        if type(target_nested_key) is not int or target_nested_key != nested_key:
            raise ValueError("Wave33 nested-key candidate only permits the checked same-key subset")
        if (not isinstance(nested_key_mapping_evidence, str) or
                "porting_wave33_smallarm_evidence.json" not in nested_key_mapping_evidence or
                "porting_wave34_smallarm_evidence.json" not in nested_key_mapping_evidence):
            raise ValueError("a smallarm +0x14 projection requires Wave33 row captures and Wave34 consumer review")
    raw_scalar = source_raw[0:4]
    raw_gate = source_raw[0x15C:0x15D]
    mapped = host_smallarm_id is not None
    field_projections = [
        {"source_offset_bytes": 0, "target_offset_bytes": 0, "width_bytes": 4,
         "native_type": "float32", "raw_hex": raw_scalar.hex(),
         "value_f32": struct.unpack("<f", raw_scalar)[0],
         "consumer_equivalence": "both aggregate consumers load float32, CVTTSS2SI to int, then retain only integer > double 100.0"},
        {"source_offset_bytes": 0x15C, "target_offset_bytes": 0x15C, "width_bytes": 1,
         "native_type": "u8 truth gate", "raw_hex": raw_gate.hex(), "value_u8": raw_gate[0],
         "consumer_equivalence": "both emitters include kind=1 only when this byte is nonzero"},
        {"source_offset_bytes": 0x154, "target_offset_bytes": 0x154 if host_counter_category is not None else None,
         "width_bytes": 4, "native_type": "u32 per-title Ammo counter-category vector key",
         "raw_hex": source_raw[0x154:0x158].hex(), "value_u32": counter_category,
         "target_value_u32": host_counter_category, "target_status": counter_status,
         "mapping_evidence": counter_mapping_evidence if counter_status == "EXACT_COUNTER_VIEW_MAPPING" else None,
         "consumer_equivalence": "The paired source/host inventory consumers index their respective shared EDX count vectors with smallarm row+0x154; the same vectors also receive Ammo-record +0x58 category indices (global address table base +0x58). This field is a counter-category key, not an Ammo row ID."},
        {"source_offset_bytes": 0x14, "target_offset_bytes": None,
         "width_bytes": 4, "native_type": "u32 nested title-local lookup key",
         "raw_hex": source_raw[0x14:0x18].hex(), "value_u32": nested_key,
         "target_value_u32": target_nested_key,
         "target_status": "EXACT_NESTED_CONSUMER_VIEW_CANDIDATE" if target_nested_key is not None else "SOURCE_CAPTURED_NESTED_LOOKUP_UNMAPPED",
         "mapping_evidence": nested_key_mapping_evidence if target_nested_key is not None else None,
         "consumer_scope_only": True,
         "requires_remaining_consumers_review": True if target_nested_key is not None else None,
         "consumer_equivalence": "The checked paired lookup chains identify same-key candidates for these four captured keys. Additional direct consumers of adjacent primary/secondary fields remain unreviewed; no host +0x14 write is authorized."},
    ]
    target_patch = None
    if mapped:
        writes = [{"offset_bytes": field["target_offset_bytes"], "raw_hex": field["raw_hex"]}
                  for field in field_projections[:2]]
        if host_counter_category is not None:
            writes.append({"offset_bytes": 0x154, "raw_hex": host_counter_category.to_bytes(4, "little").hex()})
        target_patch = {"host_smallarm_id": host_smallarm_id,
                        "writes": writes}
    return {
        "field_domain": "paired kind1 emission gate, aggregate scalar, Ammo counter-category key, and bounded nested lookup-key candidate",
        "source_smallarm_id": source_smallarm_id,
        "source_identity_domain": "CMBS smallarm table index",
        "source_record_stride_bytes": SOURCE_SMALLARM_STRIDE,
        "source_record_address": hex(SOURCE_SMALLARM_BASE + source_smallarm_id * SOURCE_SMALLARM_STRIDE),
        "source_kind1_emission_gate_open": raw_gate[0] != 0,
        "field_projections": field_projections,
        "source_smallarm_plus_0x14_lookup_key": nested_key,
        "target_smallarm_plus_0x14_lookup_key": target_nested_key,
        "plus_0x14_status": "EXACT_NESTED_CONSUMER_VIEW_CANDIDATE" if target_nested_key is not None else "SOURCE_CAPTURED_NESTED_TITLE_LOCAL_LOOKUP_UNMAPPED",
        "plus_0x14_consumer_scope_only": True,
        "plus_0x14_requires_remaining_consumers_review": True if target_nested_key is not None else None,
        "plus_0x14_mapping_evidence": nested_key_mapping_evidence if target_nested_key is not None else None,
        "host_smallarm_id": host_smallarm_id,
        "host_identity_domain": "CMSF2 smallarm table index" if mapped else None,
        "host_record_stride_bytes": HOST_SMALLARM_STRIDE if mapped else None,
        "host_record_address": hex(HOST_SMALLARM_BASE + host_smallarm_id * HOST_SMALLARM_STRIDE) if mapped else None,
        "host_sparse_patch": target_patch,
        "identity_mapping_evidence": approval_evidence.strip() if mapped else None,
        "status": "SPARSE_KIND1_FIELDS_PROJECTED" if mapped else "SOURCE_KIND1_FIELDS_CAPTURED_TARGET_ID_UNMAPPED",
        "complete_host_record_emitted": False,
        "host_kind1_emission_gate": "SAME_OFFSET_BYTE_PROJECTED" if mapped else "UNRESOLVED_NOT_PROJECTED",
    }


def build_smallarm_kind1_view(catalog: dict[str, Any],
                              approved_smallarm_map: dict[int, int] | None = None,
                              approval_evidence: str | None = None,
                              approved_ammo_map: dict[int, int] | None = None,
                              ammo_mapping_evidence: str | None = None,
                              approved_counter_category_map: dict[int, int] | None = None,
                              counter_mapping_evidence: str | None = None,
                              exact_nested_key_map: dict[int, int] | None = None,
                              nested_key_mapping_evidence: str | None = None) -> dict[str, Any]:
    """Build a sparse projection for source smallarms reachable through d40+0x18."""
    if catalog.get("source_title") != "CMBS" or catalog.get("memory_layout", {}).get("program") != SOURCE_PROGRAM:
        raise ValueError("input must be the exact CMBS reachable infantry catalog")
    memory = catalog["memory_layout"]
    templates = memory["soldier_template_consumer_slices"]["referenced_slices"]
    d40 = memory["weapon_definition_40_consumer_slices"]["referenced_slices"]
    smallarms = memory["source_smallarm_records"]["records"]
    reachable_ids: set[int] = set()
    for template in templates.values():
        d40_id = int(template["weapon_definition_40_id"])
        record = d40.get(str(d40_id))
        if not isinstance(record, dict):
            raise ValueError(f"missing exact d40 source slice {d40_id}")
        raw_d40 = bytes(record["raw_bytes"])
        if len(raw_d40) != 0x40:
            raise ValueError(f"d40 source slice {d40_id} is not exactly 0x40 bytes")
        smallarm_id = int.from_bytes(raw_d40[0x18:0x1C], "little")
        if 0 < smallarm_id < 0x1B:
            reachable_ids.add(smallarm_id)
    projections = []
    mapping = approved_smallarm_map or {}
    for source_id in sorted(reachable_ids):
        capture = smallarms.get(str(source_id))
        if not isinstance(capture, dict):
            raise ValueError(f"missing exact source smallarm row {source_id}")
        raw = bytes(capture["raw_bytes"])
        projections.append(project_smallarm_kind1_fields(
            source_id, raw, mapping.get(source_id),
            approval_evidence if source_id in mapping else None,
            approved_ammo_map, ammo_mapping_evidence,
            approved_counter_category_map, counter_mapping_evidence,
            exact_nested_key_map, nested_key_mapping_evidence))
    return {
        "schema": "aio.cmx2.smallarm.kind1-source-projection.v1",
        "source_title": "CMBS",
        "source_program": SOURCE_PROGRAM,
        "target_title": "CMSF2",
        "runtime_ready": False,
        "source_selection": "unique smallarm IDs read from reachable soldier-template d40+0x18 slices, limited to the direct FUN_006BD100 branch 1..0x1A",
        "consumer_pair_evidence": EVIDENCE["smallarm_aggregate_native_evidence"],
        "host_identity_map_status": "CALLER_SUPPLIED_APPROVED_MAP" if mapping else "UNMAPPED",
        "counter_category_mapping_status": "WAVE31_EXACT_COUNTER_VIEW_MAP" if approved_counter_category_map else "ZERO_ONLY_OTHER_CATEGORIES_UNMAPPED",
        "nested_key_mapping_status": "WAVE34_CHECKED_CONSUMER_VIEW_CANDIDATE" if exact_nested_key_map else "UNMAPPED",
        "rows": projections,
        "summary": {
            "reachable_source_smallarm_ids": len(projections),
            "source_gate_open": sum(row["source_kind1_emission_gate_open"] for row in projections),
            "host_sparse_field_patches": sum(row["host_sparse_patch"] is not None for row in projections),
            "source_smallarm_counter_keys_resolved": sum(row["field_projections"][2]["target_value_u32"] is not None for row in projections),
            "source_smallarm_nonzero_counter_keys_unmapped": sum(row["field_projections"][2]["value_u32"] != 0 and row["field_projections"][2]["target_value_u32"] is None for row in projections),
            "nested_lookup_keys_projectable": 0,
            "nested_lookup_key_candidates": sum(row["plus_0x14_status"] == "EXACT_NESTED_CONSUMER_VIEW_CANDIDATE" for row in projections),
            "nested_lookup_keys_unmapped": sum(row["plus_0x14_status"] != "EXACT_NESTED_CONSUMER_VIEW_CANDIDATE" for row in projections),
            "full_host_records_emitted": 0,
        },
    }


def _hw_native_fields(raw: bytes) -> dict[str, Any]:
    if len(raw) != SOURCE_HW_STRIDE:
        raise ValueError("CMBS HeavyWeapon rows must be exact 0x2D8-byte captures")
    return {
        "kind0_emission_gate_plus_0x24": raw[0x180],
        "native_kind0_scalar_selector_byte_plus_0x25": raw[0x181],
        "native_float_plus_0_hex": raw[0x15C:0x160].hex(),
        "coordinate_provenance": {
            "record_origin": "CMBS primary native key-reader row origin",
            "record_origin_address": hex(SOURCE_HW_ROW_BASE),
            "consumer_window_origin_address": hex(SOURCE_HW_LEGACY_WINDOW_BASE),
            "consumer_window_offset_from_record_bytes": SOURCE_HW_LEGACY_WINDOW_OFFSET,
            "float_physical_offset_bytes": 0x15C,
            "emission_gate_physical_offset_bytes": 0x180,
            "scalar_selector_physical_offset_bytes": 0x181,
            "legacy_window_offsets_bytes": {"float": 0, "emission_gate": 0x24, "scalar_selector": 0x25},
        },
        "native_consumers": [
            "FUN_006BD100 checks the legacy consumer-window byte +0x24 (physical row +0x180) before kind=0 emission",
            "FUN_0070B5E0 reads the legacy consumer-window float +0 (physical row +0x15C) when legacy byte +0x25 (physical row +0x181) is zero; otherwise uses DAT_00BB0684; aggregate business meaning is unverified",
        ],
    }


def _primary_initializer_ammo_slots(raw: bytes, source_id: int, source_address: int) -> dict[str, Any]:
    """Decode only the bounded Ammo-ID list read by the primary initializer."""
    if len(raw) != SOURCE_HW_STRIDE:
        raise ValueError("CMBS HeavyWeapon Ammo slots require an exact physical 0x2D8-byte row")
    slots: list[dict[str, Any]] = []
    terminator_slot_index = None
    terminator_offset = None
    terminator_raw_hex = None
    for slot_index in range(0x18):
        offset = 0x24 + slot_index * 0x0C
        entry = raw[offset:offset + 0x0C]
        if len(entry) != 0x0C:
            raise ValueError(f"CMBS HeavyWeapon {source_id} Ammo slot {slot_index} exceeds physical row")
        ammo_id = int.from_bytes(entry[:4], "little")
        if ammo_id == 0:
            terminator_slot_index = slot_index
            terminator_offset = offset
            terminator_raw_hex = entry.hex()
            break
        slots.append({
            "slot_index": slot_index,
            "physical_record_offset_bytes": offset,
            "source_ammo_id": ammo_id,
            "opaque_following_8_bytes_hex": entry[4:].hex(),
            "source_ammo_row_ref": None,
            "host_ammo_id": None,
            "status": "SOURCE_AMMO_ID_CAPTURED_HOST_UNMAPPED",
        })
    return {
        "source_identity_domain": "CMBS HeavyWeapon table index",
        "source_heavyweapon_id": source_id,
        "source_record_address": hex(source_address),
        "initializer_function": "FUN_005BC9C0",
        "slot_base_physical_offset_bytes": 0x24,
        "slot_stride_bytes": 0x0C,
        "slot_limit": 0x18,
        "active_slots": slots,
        "termination": {
            "slot_index": terminator_slot_index,
            "physical_record_offset_bytes": terminator_offset,
            "reason": "ZERO_AMMO_ID" if terminator_slot_index is not None else "MAXIMUM_24_SLOTS",
            "entry_raw_hex": terminator_raw_hex,
        },
        "semantic_limits": "The first DWORD is the literal source Ammo table ID. The following 8 bytes are preserved opaque. No host Ammo mapping is emitted.",
    }


def _initializer_ammo_summary(hw_rows: dict[str, Any]) -> dict[str, int]:
    slot_count = sum(
        len(row.get("primary_initializer_ammo_slots", {}).get("active_slots", []))
        for row in hw_rows.values() if isinstance(row, dict)
    )
    terminated_by_zero = sum(
        row.get("primary_initializer_ammo_slots", {}).get("termination", {}).get("reason") == "ZERO_AMMO_ID"
        for row in hw_rows.values() if isinstance(row, dict)
    )
    capped_at_24 = sum(
        row.get("primary_initializer_ammo_slots", {}).get("termination", {}).get("reason") == "MAXIMUM_24_SLOTS"
        for row in hw_rows.values() if isinstance(row, dict)
    )
    return {
        "active_source_initializer_ammo_slots": slot_count,
        "heavyweapon_rows_terminated_by_zero_ammo_id": terminated_by_zero,
        "heavyweapon_rows_reaching_24_slot_limit": capped_at_24,
    }


def _load_primary_native_hw_rows(capture: dict[str, Any], requested_ids: set[int]) -> tuple[dict[str, bytes], dict[str, dict[str, Any]]]:
    if capture.get("program") != "cmbs_unpacked.exe":
        raise ValueError("primary HeavyWeapon capture must come from /cmbs_unpacked.exe")
    section = capture.get("primary_native_key_reader_rows")
    if not isinstance(section, dict) or section.get("range_kind") != "native_key_reader_index_domain_not_capacity":
        raise ValueError("primary HeavyWeapon capture lacks the native key-reader row section")
    if (int(section.get("row_base", "-1"), 16) != SOURCE_HW_ROW_BASE or
            int(section.get("row_stride_bytes", -1)) != SOURCE_HW_STRIDE or
            int(section.get("reader_entry_count", -1)) != 56 or
            int(section.get("legacy_header_window_offset_from_row_base_bytes", -1)) != SOURCE_HW_LEGACY_WINDOW_OFFSET):
        raise ValueError("primary HeavyWeapon capture row origin/stride/count does not match reviewed CMBS coordinates")
    entries = section.get("entries")
    if not isinstance(entries, list):
        raise ValueError("primary HeavyWeapon capture entries must be a list")
    by_id: dict[int, dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("status") != "captured":
            continue
        row_id = int(entry["index"])
        address = int(entry["address"], 16)
        raw = bytes.fromhex(entry["raw_hex"])
        expected_address = SOURCE_HW_ROW_BASE + row_id * SOURCE_HW_STRIDE
        if (row_id in by_id or address != expected_address or
                int(entry.get("read_length_bytes", -1)) != SOURCE_HW_STRIDE or len(raw) != SOURCE_HW_STRIDE):
            raise ValueError(f"malformed physical HeavyWeapon row capture at index {row_id}")
        if address + 4 != int(entry["reader_key_address"], 16) or raw[4:8].hex() != entry["reader_key_raw_hex"]:
            raise ValueError(f"HeavyWeapon key-reader evidence disagrees with physical row {row_id}")
        by_id[row_id] = entry
    physical_rows: dict[str, bytes] = {}
    legacy_views: dict[str, dict[str, Any]] = {}
    for row_id in sorted(requested_ids):
        entry = by_id.get(row_id)
        if entry is None:
            raise ValueError(f"requested source HeavyWeapon id {row_id} is outside the captured physical key-reader rows")
        raw = bytes.fromhex(entry["raw_hex"])
        key = str(row_id)
        physical_rows[key] = raw
        legacy_address = SOURCE_HW_LEGACY_WINDOW_BASE + row_id * SOURCE_HW_STRIDE
        next_entry = by_id.get(row_id + 1)
        view: dict[str, Any] = {
            "address": hex(legacy_address),
            "offset_from_physical_record_bytes": SOURCE_HW_LEGACY_WINDOW_OFFSET,
            "read_length_bytes": SOURCE_HW_STRIDE,
            "range_kind": "legacy_consumer_window_not_physical_record",
            "crosses_into_next_physical_row": True,
        }
        if next_entry is not None:
            next_raw = bytes.fromhex(next_entry["raw_hex"])
            view_raw = raw[SOURCE_HW_LEGACY_WINDOW_OFFSET:] + next_raw[:SOURCE_HW_LEGACY_WINDOW_OFFSET]
            if len(view_raw) != SOURCE_HW_STRIDE:
                raise ValueError(f"legacy consumer window reconstruction failed for source HeavyWeapon id {row_id}")
            view["status"] = "derived_from_adjacent_physical_rows"
            view["raw_hex"] = view_raw.hex()
        else:
            view["status"] = "next_physical_row_not_captured"
            view["raw_hex"] = None
        legacy_views[key] = view
    return physical_rows, legacy_views


def refresh_heavyweapon_rows(projection: dict[str, Any], capture: dict[str, Any]) -> dict[str, Any]:
    """Replace legacy HeavyWeapon consumer windows with captured physical rows.

    The old wave28 projection remains the source of the reachable ID set and
    all smallarm/support/remap data. Its HeavyWeapon raw bytes were a consumer
    window beginning at physical-row +0x15C, so they are retained only as a
    separately labeled legacy window after checking them against adjacent
    physical captures.
    """
    if (projection.get("schema") != "aio.cmbs.infantry-equipment.source-view.v1"
            or projection.get("source_program") != SOURCE_PROGRAM
            or projection.get("runtime_ready") is not False):
        raise ValueError("unexpected partial CMBS equipment projection")
    old_rows = projection.get("source_heavyweapon_rows")
    if not isinstance(old_rows, dict):
        raise ValueError("CMBS equipment projection lacks source_heavyweapon_rows")
    requested_ids = {int(row.get("source_heavyweapon_id", key)) for key, row in old_rows.items()}
    physical_rows, legacy_views = _load_primary_native_hw_rows(capture, requested_ids)
    updated = copy.deepcopy(projection)
    updated_rows = updated["source_heavyweapon_rows"]
    for source_id in sorted(requested_ids):
        key = str(source_id)
        row = updated_rows.get(key)
        if not isinstance(row, dict):
            raise ValueError(f"CMBS HeavyWeapon row {source_id} is not keyed by its source ID")
        legacy_window = legacy_views[key]
        if legacy_window.get("status") != "derived_from_adjacent_physical_rows":
            raise ValueError(f"cannot preserve legacy HeavyWeapon window for source ID {source_id}")
        old_raw = row.get("raw_hex")
        if old_raw != legacy_window.get("raw_hex"):
            raise ValueError(f"legacy HeavyWeapon projection disagrees with physical captures for source ID {source_id}")
        physical_address = SOURCE_HW_ROW_BASE + source_id * SOURCE_HW_STRIDE
        old_address = row.get("source_record_address")
        expected_legacy_address = SOURCE_HW_LEGACY_WINDOW_BASE + source_id * SOURCE_HW_STRIDE
        if old_address is not None and int(old_address, 16) != expected_legacy_address:
            raise ValueError(f"legacy HeavyWeapon address is unexpected for source ID {source_id}")
        row["legacy_projection_provenance"] = {
            "previous_source_record_address": old_address,
            "previous_raw_coordinate_kind": "legacy_header_consumer_window_from_wave28_projection",
            "legacy_window_matches_adjacent_physical_captures": True,
        }
        row["source_record_address"] = hex(physical_address)
        row["physical_record_address"] = hex(physical_address)
        row["physical_record_origin_source"] = "analysis/porting_wave55_native_cmbs.json#primary_native_key_reader_rows"
        row["raw_coordinate_kind"] = "native_physical_record_from_row_origin"
        row["native_consumed_fields"] = _hw_native_fields(physical_rows[key])
        row["raw_hex"] = physical_rows[key].hex()
        row["legacy_header_consumer_window"] = legacy_window
        row["primary_initializer_ammo_slots"] = _primary_initializer_ammo_slots(
            physical_rows[key], source_id, physical_address)
    inventory_rows = updated.get("source_inventory_heavyweapon_slices")
    if isinstance(inventory_rows, dict):
        capture_entries = capture["primary_native_key_reader_rows"]["entries"]
        captured_ids = {int(entry["index"]) for entry in capture_entries
                        if isinstance(entry, dict) and entry.get("status") == "captured"}
        for key, inventory_row in inventory_rows.items():
            source_id = int(inventory_row.get("source_heavyweapon_id", key))
            if source_id not in captured_ids:
                raise ValueError(f"inventory HeavyWeapon ID {source_id} has no captured physical row origin")
            expected_inventory_address = SOURCE_HW_INVENTORY_BASE + source_id * SOURCE_HW_STRIDE
            if int(inventory_row.get("read_address", "-1"), 16) != expected_inventory_address:
                raise ValueError(f"inventory HeavyWeapon address is unexpected for source ID {source_id}")
            inventory_row.pop("owner_relation_to_0x00BFAA0C_table", None)
            inventory_row["owner_relation_to_physical_record"] = {
                "record_origin_address": hex(SOURCE_HW_ROW_BASE + source_id * SOURCE_HW_STRIDE),
                "offset_from_physical_record_bytes": SOURCE_HW_INVENTORY_BASE - SOURCE_HW_ROW_BASE,
                "consumer_expression": "FUN_006BD420 reads 0x00BFA8CC + id*0x2D8",
                "coordinate_relation": "0x00BFA8CC = physical HeavyWeapon row origin 0x00BFA8B0 + 0x1C",
                "semantic_scope": "independent FUN_006BD420 inventory consumer; not the initializer Ammo-ID input at physical row +0x24",
            }
    updated["heavyweapon_capture_provenance"] = {
        "physical_rows": "analysis/porting_wave55_native_cmbs.json#primary_native_key_reader_rows",
        "legacy_header_consumer_window": "derived from adjacent physical captures at row +0x15C; checked against prior projection",
        "inventory_consumer": "FUN_006BD420 read base 0x00BFA8CC is physical row origin +0x1C; distinct from initializer Ammo input at +0x24",
        "refreshed_source_ids": sorted(requested_ids),
        "legacy_projection_source": "db/derived/infantry/cmbs_equipment_wave28.json",
    }
    updated_summary = updated.setdefault("summary", {})
    updated_summary.update(_initializer_ammo_summary(updated_rows))
    return updated


def _support_native_fields(raw: bytes) -> dict[str, Any]:
    if len(raw) != SOURCE_SUPPORT_STRIDE:
        raise ValueError("CMBS Support rows must be exact 0x228-byte captures")
    return {
        "native_float_plus_0_hex": raw[:4].hex(),
        "native_consumers": [
            "FUN_006BD100 emits kind=2 when the d38 +0x30 source ID is nonzero",
            "FUN_0070B5E0 reads float +0 for a kind=2 emitted pair",
        ],
    }


def build_equipment_view(catalog: dict[str, Any], ammo_rows: dict[int, bytes],
                         ghidra_url: str, context_limit_a: int | None = None,
                         context_limit_b: int | None = None,
                         approved_ammo_map: dict[int, int] | None = None,
                         approved_smallarm_map: dict[int, int] | None = None,
                         approved_heavyweapon_map: dict[int, int] | None = None,
                         approval_evidence: dict[str, str] | None = None,
                         approved_counter_category_map: dict[int, int] | None = None,
                         counter_mapping_evidence: str | None = None,
                         exact_nested_key_map: dict[int, int] | None = None,
                         nested_key_mapping_evidence: str | None = None,
                         primary_native_capture: dict[str, Any] | None = None,
                         smallarm_class_targets: dict[str, dict[str, Any]] | None = None
                         ) -> dict[str, Any]:
    if catalog.get("source_title") != "CMBS" or catalog.get("memory_layout", {}).get("program") != SOURCE_PROGRAM:
        raise ValueError("input must be the exact CMBS reachable infantry catalog")
    memory = catalog["memory_layout"]
    templates = memory["soldier_template_consumer_slices"]["referenced_slices"]
    d38 = memory["weapon_definition_38_consumer_slices"]["referenced_slices"]
    d40 = memory["weapon_definition_40_consumer_slices"]["referenced_slices"]
    smallarms = memory["source_smallarm_records"]["records"]

    # Exact native loads from FUN_006BD100: d38[+0] and d40[+0x34] enter
    # FUN_005BCB40(selector, 0, 0) resolves its alias layer. Its returned
    # values <=0x38 are direct; 0x39..0x3E go through the exact 0x0C remap
    # table at A9B60C; larger inputs need further alias resolution.
    support_ids: set[int] = set()
    rows: list[dict[str, Any]] = []
    for template_key, template in sorted(templates.items(), key=lambda item: int(item[0])):
        template_id = int(template_key)
        d38_id = int(template["weapon_definition_38_id"])
        d40_id = int(template["weapon_definition_40_id"])
        d38_entry = d38[str(d38_id)]
        d40_entry = d40[str(d40_id)]
        raw38, raw40 = d38_entry["raw_bytes"], d40_entry["raw_bytes"]
        if len(raw38) != 0x38 or len(raw40) != 0x40:
            raise ValueError(f"template {template_id} references an incomplete source equipment slice")

        hw_inputs = [
            {"source_field": "d38+0x00", "selector_id": _u32(raw38, 0),
             "slice_id": d38_id, "slice_address": hex(0x00B66CB4 + d38_id * 0x38)},
            {"source_field": "d40+0x34", "selector_id": _u32(raw40, 0x34),
             "slice_id": d40_id, "slice_address": hex(0x00B63B54 + d40_id * 0x40)},
        ]
        for item in hw_inputs:
            item["resolver"] = "FUN_005BCB40(selector, 0, 0)"
            item["resolved_source_heavyweapon_id"] = item["selector_id"] if 0 < item["selector_id"] <= 0x38 else None
            item["resolution_status"] = (
                "ZERO_SENTINEL" if item["selector_id"] == 0 else
                "DIRECT_SOURCE_ID" if item["selector_id"] <= 0x38 else
                "NATIVE_REMAP_TABLE" if item["selector_id"] <= 0x3E else
                "ALIAS_RESOLUTION_REQUIRED"
            )

        support_id = _u32(raw38, 0x30)
        if support_id:
            support_ids.add(support_id)
        smallarm_class = _u32(raw40, 0x18)
        smallarm_ref: dict[str, Any] | None = None
        if 0 < smallarm_class < 0x1B:
            record = smallarms.get(str(smallarm_class))
            if not isinstance(record, dict):
                raise ValueError(f"missing exact source smallarm row {smallarm_class}")
            consumed = _smallarm_native_fields(record["raw_bytes"])
            smallarm_ref = {
                "source_smallarm_id": smallarm_class,
                "source_identity_domain": "CMBS smallarm table index",
                "source_record_address": record["native_record_base"],
                "native_fields": consumed,
                "status": "KIND1_EMITTED" if consumed["kind1_gate_plus_0x15c"] else "KIND1_GATE_CLOSED",
                "host_identity": "UNMAPPED",
                "host_record_conversion": "UNRESOLVED",
            }
        elif smallarm_class == 0x1C:
            smallarm_ref = {"source_smallarm_id": smallarm_class,
                            "status": "WEATHER_DEPENDENT_OTHER_CONSUMER_PATH",
                            "note": "not emitted by FUN_006BD100's direct 1..0x1A class branch"}
        elif smallarm_class == 0x1B:
            smallarm_ref = {"source_smallarm_id": smallarm_class, "status": "NATIVE_BOUNDARY_EXCLUDED"}
        elif smallarm_class != 0:
            # The class word is non-zero but outside both the direct emitter
            # domain (1..0x1A) and the two captured exception classes.  It is a
            # real source value: emit it as source-only instead of leaving the
            # template without any smallarm reference.
            smallarm_ref = {
                "source_smallarm_id": smallarm_class,
                "source_identity_domain": "CMBS smallarm table index",
                "status": "CLASS_OUTSIDE_CAPTURED_EMITTER_DOMAIN",
                "host_identity": "UNMAPPED",
                "host_record_conversion": "UNRESOLVED",
                "note": ("D40 +0x18 is non-zero but outside the proven direct "
                         "emitter range 1..0x1A and the captured 0x1B/0x1C "
                         "exceptions; no source row or consumer branch is "
                         "claimed for it"),
            }

        packet_requests = d40_entry.get("native_ammo_packet_requests")
        if packet_requests is None:
            # Use the native three-pair stop condition, not a broad raw-word scan.
            packet_requests = []
            for slot in range(3):
                offset = slot * 8
                count = int.from_bytes(bytes(raw40[offset + 4:offset + 8]), "little", signed=True)
                if count < 1:
                    break
                packet_requests.append({"request_slot": slot,
                                        "packet_id": _u32(raw40, offset),
                                        "base_count": count,
                                        "packet_id_offset_bytes": offset,
                                        "base_count_offset_bytes": offset + 4})
        resolved_packets = []
        host_packet_slots = []
        for request in packet_requests:
            translation = translate_source_request(
                ammo_rows, int(request["packet_id"]), context_limit_a, context_limit_b,
                approved_ammo_map or {})
            source_resolution = {key: value for key, value in translation.items()
                                 if key not in ("host_ammo_id",)}
            if source_resolution.get("final_source_ammo_id") is not None and source_resolution["status"] == "UNMAPPED":
                source_resolution["status"] = "SOURCE_RESOLVED"
            resolved_packets.append({
                **request,
                "source_packet_identity_domain": "CMBS Packet_SoldierAmmo ID",
                "source_resolution": source_resolution,
                "host_packet_id": translation.get("host_ammo_id"),
                "host_status": translation["status"],
            })
            host_packet_slots.append({
                "host_d40_offset_bytes": request["packet_id_offset_bytes"],
                "host_count_offset_bytes": request["base_count_offset_bytes"],
                "host_packet_id": translation.get("host_ammo_id"),
                "host_base_count": request["base_count"],
                "source_final_ammo_id": translation.get("final_source_ammo_id"),
                "status": translation["status"],
                "native_host_scaling": "base_count * faction_scale + 0.25, then integer conversion (FUN_006A2C10)",
            })

        # The source cost consumer calls FUN_006BD100 with the final vector
        # argument null. The d38 +0/+4 vector copied by that optional argument
        # is therefore not represented as a cost/loadout candidate here.
        rows.append({
            "source_template_id": template_id,
            "source_template_address": hex(0x00C41D18 + template_id * 0x18),
            "source_d38_id": d38_id,
            "source_d40_id": d40_id,
            "heavyweapon_inputs": hw_inputs,
            "smallarm_candidate": smallarm_ref,
            "support_candidate": ({
                "source_support_id": support_id,
                "source_identity_domain": "CMBS Support table index",
                "source_record_address": hex(0x00A9D494 + support_id * SOURCE_SUPPORT_STRIDE),
                "status": "KIND2_EMITTED",
                "host_identity": "UNMAPPED",
                "host_record_conversion": "UNRESOLVED",
            } if support_id else None),
            "source_ammo_requests": resolved_packets,
            "host_d40_packet_projection": {
                "host_definition_domain": "CMSF2 0x40 consumer slice index is not assigned here",
                "native_consumer": {"program": "/CM Shock Force 2.exe", "function": "FUN_006A2C10",
                                    "slice_base": "0x00B23EC4", "stride_bytes": 0x40,
                                    "packet_offsets": [0, 8, 16], "count_offsets": [4, 12, 20]},
                "packet_slots": host_packet_slots,
                "unmodeled_source_d40_fields": "opaque; no source slice is copied as a host record",
            },
            "host_loadout_status": "SOURCE_ONLY_UNMAPPED",
        })

    remap_selectors = {item["selector_id"] for row in rows for item in row["heavyweapon_inputs"]
                       if 0x38 < item["selector_id"] <= 0x3E}
    remap_rows = _capture_rows(ghidra_url, remap_selectors, SOURCE_HW_REMAP_BASE,
                               SOURCE_HW_REMAP_STRIDE, SOURCE_PROGRAM)
    remap_targets = {int(key): int.from_bytes(raw[:4], "little") for key, raw in remap_rows.items()}
    for row in rows:
        for item in row["heavyweapon_inputs"]:
            selector = item["selector_id"]
            if selector in remap_targets:
                item["resolved_source_heavyweapon_id"] = remap_targets[selector]
                item["remap_row_address"] = hex(SOURCE_HW_REMAP_BASE + selector * SOURCE_HW_REMAP_STRIDE)
                item["remap_row_raw_hex"] = remap_rows[str(selector)].hex()
        source_d40 = bytes(d40[str(row["source_d40_id"])]["raw_bytes"])
        row["d40_host_consumed_field_projection"] = convert_d40_consumed_fields(
            source_d40, ammo_rows, context_limit_a, context_limit_b,
            approved_ammo_map, approved_smallarm_map, approved_heavyweapon_map,
            remap_rows, smallarm_class_targets)
    # FUN_006BD420 is a distinct inventory consumer. Unlike FUN_006AA820,
    # its d40/d38 packet loops stop at packet ID zero, and it also consumes
    # the remap row's second DWORD plus smallarm table +0x34 rows.
    inventory_by_template: dict[str, dict[str, Any]] = {}
    inventory_hw_ids: set[int] = set()
    inventory_class_ids: set[int] = set()
    weather_pending: list[dict[str, Any]] = []
    for row in rows:
        template_id = row["source_template_id"]
        d38_id, d40_id = row["source_d38_id"], row["source_d40_id"]
        raw38 = bytes(d38[str(d38_id)]["raw_bytes"])
        raw40 = bytes(d40[str(d40_id)]["raw_bytes"])
        selector_items = []
        gate_word = int.from_bytes(raw38[4:6], "little")
        for name, selector in (("d38+0x00", _u32(list(raw38), 0)),
                               ("d40+0x34", _u32(list(raw40), 0x34))):
            candidates = _resolve_inventory_selector(selector, remap_rows)
            if name == "d38+0x00" and gate_word == 0:
                for candidate in candidates:
                    candidate["status"] = "GATED_BY_D38_WORD_PLUS_4_ZERO"
            for candidate in candidates:
                if candidate.get("source_heavyweapon_id") is not None and candidate.get("status") != "GATED_BY_D38_WORD_PLUS_4_ZERO":
                    inventory_hw_ids.add(int(candidate["source_heavyweapon_id"]))
            selector_items.append({"source_field": name, "selector": selector,
                                   "d38_word_plus_4_gate": gate_word if name == "d38+0x00" else None,
                                   "candidates": candidates})
        inventory_class = _u32(list(raw40), 0x18)
        # FUN_006BD420's weather branch resolves 0x1C to 0x0F only under a runtime
        # weather context that is not proven statically; keep the original class and
        # record the pending caller path instead of fixing an alias.
        if 0 < inventory_class <= 0x1A:
            inventory_class_ids.add(inventory_class)
        elif inventory_class == 0x1C:
            weather_pending.append({"source_template_id": template_id,
                                    "source_smallarm_class": inventory_class})
        packet_pairs = []
        for source_field, raw, start, slots in (("d38+0x18", raw38, 0x18, 2),
                                                 ("d40+0x00", raw40, 0x00, 3)):
            pairs = _inventory_ammo_pairs(raw, start, slots, "packet_id_zero")
            for pair in pairs:
                resolved = translate_source_request(ammo_rows, pair["packet_id"],
                                                    context_limit_a, context_limit_b,
                                                    approved_ammo_map or {})
                source_resolution = dict(resolved)
                if source_resolution.get("final_source_ammo_id") is not None and source_resolution["status"] == "UNMAPPED":
                    source_resolution["status"] = "SOURCE_RESOLVED"
                packet_pairs.append({**pair, "source_field_group": source_field,
                                     "source_resolution": source_resolution,
                                     "host_ammo_id": resolved.get("host_ammo_id"),
                                     "host_status": resolved["status"]})
        inventory_by_template[str(template_id)] = {
            "source_d38_word_plus_4": gate_word,
            "weapon_selector_candidates": selector_items,
            "source_smallarm_class": inventory_class,
            "weather_pending_caller_path": (
                inventory_class == 0x1C),
            "ammo_requests": packet_pairs,
        }
    inventory_hw_rows = _capture_rows(ghidra_url, inventory_hw_ids, SOURCE_HW_INVENTORY_BASE,
                                      SOURCE_HW_STRIDE, SOURCE_PROGRAM, capture_length=0x0C)
    smallarm_candidate_lists: dict[str, Any] = {}
    for class_id in sorted(inventory_class_ids):
        captured = smallarms.get(str(class_id))
        if not isinstance(captured, dict) or len(captured.get("raw_bytes", [])) != SOURCE_SMALLARM_STRIDE:
            raise ValueError(f"missing exact CMBS smallarm row {class_id} needed by FUN_006BD420")
        raw = bytes(captured["raw_bytes"])
        entries = []
        for index in range(24):
            offset = 0x34 + index * 0x0C
            entries.append({"index": index, "source_ammo_or_item_id": int.from_bytes(raw[offset:offset + 4], "little"),
                            "record_relative_offset": offset, "remaining_8_bytes_hex": raw[offset + 4:offset + 0x0C].hex(),
                            "status": "INDEXED_ENTRY; consumer membership condition determines whether added"})
        smallarm_candidate_lists[str(class_id)] = {
            "source_smallarm_id": class_id,
            "row_address": captured["native_record_base"],
            "candidate_table_address": hex(SOURCE_SMALLARM_BASE + class_id * SOURCE_SMALLARM_STRIDE + 0x34),
            "indexed_entry_stride": 0x0C, "indexed_entry_count_limit": 24,
            "entries": entries,
            "consumer_condition": "FUN_006BD420 checks whether selected item is already present in its local list; on no match it calls FUN_005148C0(first DWORD,1). Candidate is not asserted to be Ammo without additional type evidence.",
        }
    inventory_hw_rows_json = {
        source_id: {"source_heavyweapon_id": int(source_id),
                    "read_address": hex(SOURCE_HW_INVENTORY_BASE + int(source_id) * SOURCE_HW_STRIDE),
                    "capture_length": 0x0C, "raw_hex": raw.hex(),
                    "consumed_dwords": {"plus_0": _u32(list(raw), 0), "plus_8": _u32(list(raw), 8)},
                    "owner_relation_to_physical_record": {
                        "record_origin_address": hex(SOURCE_HW_ROW_BASE + int(source_id) * SOURCE_HW_STRIDE),
                        "offset_from_physical_record_bytes": SOURCE_HW_INVENTORY_BASE - SOURCE_HW_ROW_BASE,
                        "consumer_expression": "FUN_006BD420 reads 0x00BFA8CC + id*0x2D8",
                        "coordinate_relation": "0x00BFA8CC = physical HeavyWeapon row origin 0x00BFA8B0 + 0x1C",
                        "semantic_scope": "independent FUN_006BD420 inventory consumer; not the initializer Ammo-ID input at physical row +0x24",
                    }}
        for source_id, raw in inventory_hw_rows.items()
    }
    for row in rows:
        inventory = inventory_by_template[str(row["source_template_id"])]
        inventory["host_smallarm_id"] = (approved_smallarm_map or {}).get(inventory["source_smallarm_class"])
        inventory["smallarm_mapping_status"] = (
            "WEATHER_BRANCH_CONDITIONAL" if inventory["source_smallarm_class"] == 0x1C else
            "HOST_RESOLVED" if inventory["host_smallarm_id"] is not None else
            "ZERO_OR_OUTSIDE_BRANCH" if inventory["source_smallarm_class"] in (0, 0x1B) else "UNMAPPED")
        for selector_item in inventory["weapon_selector_candidates"]:
            for candidate in selector_item["candidates"]:
                source_id = candidate.get("source_heavyweapon_id")
                candidate["host_heavyweapon_id"] = (approved_heavyweapon_map or {}).get(source_id) if source_id is not None else None
                candidate["host_selector_id"] = None
                candidate["host_mapping_status"] = ("TARGET_HEAVYWEAPON_ID_RESOLVED_SELECTOR_ENCODING_UNRESOLVED" if candidate["host_heavyweapon_id"] is not None
                                                    else "SOURCE_GATE_CLOSED" if candidate.get("status") == "GATED_BY_D38_WORD_PLUS_4_ZERO"
                                                    else "ALIAS_UNRESOLVED" if source_id is None else "UNMAPPED")
        row["native_inventory_consumer_FUN_006BD420"] = inventory
    hw_selectors = {item["resolved_source_heavyweapon_id"] for row in rows for item in row["heavyweapon_inputs"]
                    if item.get("resolved_source_heavyweapon_id") is not None}
    if primary_native_capture is None:
        primary_native_capture = json.loads(SOURCE_HW_NATIVE_CAPTURE.read_text(encoding="utf-8"))
    resolved_hw, legacy_hw_windows = _load_primary_native_hw_rows(primary_native_capture, hw_selectors)
    support_rows = _capture_rows(ghidra_url, support_ids, SOURCE_SUPPORT_BASE, SOURCE_SUPPORT_STRIDE, SOURCE_PROGRAM)
    hw_catalog: dict[str, Any] = {}
    for source_id, raw in resolved_hw.items():
        fields = _hw_native_fields(raw)
        record_address = SOURCE_HW_ROW_BASE + int(source_id) * SOURCE_HW_STRIDE
        hw_catalog[source_id] = {
            "source_heavyweapon_id": int(source_id),
            "source_identity_domain": "CMBS HeavyWeapon table index",
            "source_record_address": hex(record_address),
            "physical_record_address": hex(record_address),
            "physical_record_origin_source": "primary_native_key_reader_rows",
            "stride_bytes": SOURCE_HW_STRIDE,
            "raw_coordinate_kind": "native_physical_record_from_row_origin",
            "native_consumed_fields": fields,
            "raw_hex": raw.hex(),
            "legacy_header_consumer_window": legacy_hw_windows[source_id],
            "primary_initializer_ammo_slots": _primary_initializer_ammo_slots(
                raw, int(source_id), record_address),
            "host_identity": "UNMAPPED",
            "host_record_conversion": "UNRESOLVED",
            "status": "SOURCE_ROW_CAPTURED",
        }
    for row in rows:
        for item in row["heavyweapon_inputs"]:
            source_id = item.get("resolved_source_heavyweapon_id")
            if source_id is None:
                item["emission_status"] = "ALIAS_OR_SENTINEL_NOT_EMITTED_BY_THIS_EXPORTER"
                continue
            capture = hw_catalog[str(source_id)]
            gate = capture["native_consumed_fields"]["kind0_emission_gate_plus_0x24"]
            item["emission_status"] = "KIND0_EMITTED" if gate else "KIND0_GATE_CLOSED"
            item["native_row_gate_plus_0x24"] = gate
            item["native_row_gate_physical_offset_bytes"] = 0x180
    support_catalog = {
        source_id: {
            "source_support_id": int(source_id),
            "source_identity_domain": "CMBS Support table index",
            "source_record_address": hex(SOURCE_SUPPORT_BASE + int(source_id) * SOURCE_SUPPORT_STRIDE),
            "stride_bytes": SOURCE_SUPPORT_STRIDE,
            "native_consumed_fields": _support_native_fields(raw),
            "raw_hex": raw.hex(),
            "host_identity": "UNMAPPED",
            "host_record_conversion": "UNRESOLVED",
        }
        for source_id, raw in support_rows.items()
    }
    reachable_smallarm_ids = sorted({
        int(row["smallarm_candidate"]["source_smallarm_id"])
        for row in rows
        if row.get("smallarm_candidate") and
        row["smallarm_candidate"].get("source_smallarm_id") is not None and
        0 < int(row["smallarm_candidate"]["source_smallarm_id"]) < 0x1B
    })
    smallarm_kind1_fields = []
    for source_id in reachable_smallarm_ids:
        capture = smallarms[str(source_id)]
        raw = bytes(capture["raw_bytes"])
        smallarm_kind1_fields.append(project_smallarm_kind1_fields(
            source_id, raw, (approved_smallarm_map or {}).get(source_id),
            (approval_evidence or {}).get("smallarm") if source_id in (approved_smallarm_map or {}) else None,
            approved_counter_category_map=approved_counter_category_map,
            counter_mapping_evidence=counter_mapping_evidence,
            exact_nested_key_map=exact_nested_key_map,
            nested_key_mapping_evidence=nested_key_mapping_evidence))
    ammo_status_counts = Counter(
        packet["source_resolution"]["status"]
        for row in rows for packet in row["source_ammo_requests"]
    )
    smallarm_status_counts = Counter(
        row["smallarm_candidate"]["status"]
        for row in rows if row["smallarm_candidate"] is not None
    )
    emitted_hw_ids = {
        item["resolved_source_heavyweapon_id"]
        for row in rows for item in row["heavyweapon_inputs"]
        if item.get("emission_status") == "KIND0_EMITTED"
    }
    emitted_hw_edges = sum(
        item.get("emission_status") == "KIND0_EMITTED"
        for row in rows for item in row["heavyweapon_inputs"]
    )
    return {
        "schema": "aio.cmbs.infantry-equipment.source-view.v1",
        "source_title": "CMBS",
        "source_program": SOURCE_PROGRAM,
        "target_title": "CMSF2",
        "runtime_ready": False,
        "conversion_scope": "source-native equipment references and consumed fields only; no cross-title record or identity mapping is approved",
        "contexts": {"context_limit_a": context_limit_a, "context_limit_b": context_limit_b,
                     "semantics": "positional signed inputs; no year/date meaning inferred"},
        "evidence": EVIDENCE,
        "native_chain": {
            "FUN_006BD100": "reads d38+0 selector and d40+0x34 selector through FUN_005BCB40(selector,0,0); emits kind0 only when HeavyWeapon row +0x24 != 0; emits kind1 from d40+0x18 for 1..0x1A when smallarm row +0x15C != 0; emits kind2 from d38+0x30 when nonzero",
            "FUN_0070B5E0": "consumes emitted pairs: kind0 HeavyWeapon +0/+0x25, kind1 smallarm +0, kind2 Support +0; source template references are from team child rows",
            "Ammo source loader": "d40 pairs at +0/+4,+8/+0xC,+0x10/+0x14 stop when signed count < 1 in FUN_006AA820; source conditional replacement applied before each host-projected packet reference",
            "Ammo target loader": "FUN_006A2C10 reads the same three pair offsets from CMSF2 stride-0x40 slices; counts remain source base counts and host applies its own faction scale plus 0.25",
            "paired_smallarm_kind1": {
                "source_emitter": {"program": SOURCE_PROGRAM, "function": "FUN_006BD100", "address": "0x006BD100",
                                   "gate": "row +0x15C != 0", "emits": "kind=1 and source smallarm table index"},
                "source_aggregate": {"program": SOURCE_PROGRAM, "function": "FUN_0070B5E0", "address": "0x0070B5E0",
                                     "stride_bytes": SOURCE_SMALLARM_STRIDE, "scalar_offset": 0,
                                     "operation": "float32 -> CVTTSS2SI -> integer contributes only when > 100.0"},
                "host_emitter": {"program": "/CM Shock Force 2.exe", "function": "FUN_006B5000", "address": "0x006B5000",
                                 "gate": "row +0x15C != 0", "emits": "kind=1 and host smallarm table index"},
                "host_aggregate": {"program": "/CM Shock Force 2.exe", "function": "FUN_00702E70", "address": "0x00702E70",
                                   "stride_bytes": HOST_SMALLARM_STRIDE, "scalar_offset": 0,
                                   "operation": "float32 -> CVTTSS2SI -> integer contributes only when > 100.0"},
                "threshold_evidence": {"source_address": "0x00BAFD90", "host_address": "0x00BAD7B8",
                                       "raw_hex_both": "0000000000005940", "value_f64": 100.0},
                "limits": "field-layout projection only; no source-to-host smallarm identity is inferred and no full row is emitted",
            },
            "not_included": "the optional d38+0/+4 vector is not consumed by the FUN_0070B5E0 caller (it passes the final argument as null); selectors >=0x3F, support weapon construction, and cross-title row mapping are not resolved",
        },
        "source_smallarm_kind1_field_projections": {
            "schema": "aio.cmx2.smallarm.kind1-field-projection.v1",
            "scope": "unique source smallarm rows referenced by the reachable templates; only paired emitter gate +0x15C and aggregate scalar +0",
            "source_ids": reachable_smallarm_ids,
            "rows": smallarm_kind1_fields,
            "host_identity_map_status": "CALLER_SUPPLIED_APPROVED_MAP" if approved_smallarm_map else "UNMAPPED",
            "counter_category_mapping_status": "WAVE31_EXACT_COUNTER_VIEW_MAP" if approved_counter_category_map else "ZERO_ONLY_OTHER_CATEGORIES_UNMAPPED",
            "nested_key_mapping_status": "WAVE34_CHECKED_CONSUMER_VIEW_CANDIDATE" if exact_nested_key_map else "UNMAPPED",
            "full_host_records_emitted": 0,
        },
        "source_templates": rows,
        "source_heavyweapon_selector_remap_rows": {
            key: {"source_selector": int(key), "table_address": hex(SOURCE_HW_REMAP_BASE + int(key) * SOURCE_HW_REMAP_STRIDE),
                  "raw_hex": raw.hex(), "resolved_source_heavyweapon_id": remap_targets[int(key)]}
            for key, raw in remap_rows.items()
        },
        "source_heavyweapon_rows": hw_catalog,
        "source_support_rows": support_catalog,
        "source_inventory_heavyweapon_slices": inventory_hw_rows_json,
        "source_inventory_smallarm_indexed_candidates": smallarm_candidate_lists,
        "cross_title_mapping": {"heavyweapon": "CALLER_SUPPLIED_APPROVED_MAP" if approved_heavyweapon_map else "UNMAPPED",
                                "smallarm": "CALLER_SUPPLIED_APPROVED_MAP" if approved_smallarm_map else "UNMAPPED",
                                "support": "UNMAPPED",
                                "ammo": "CALLER_SUPPLIED_APPROVED_MAP" if approved_ammo_map else "EXPLICIT_MAP_REQUIRED"},
        "approved_mapping_inputs": {
            "ammo": {"entry_count": len(approved_ammo_map or {}), "evidence": (approval_evidence or {}).get("ammo")},
            "smallarm": {"entry_count": len(approved_smallarm_map or {}), "evidence": (approval_evidence or {}).get("smallarm")},
            "heavyweapon": {"entry_count": len(approved_heavyweapon_map or {}), "evidence": (approval_evidence or {}).get("heavyweapon")},
            "smallarm_counter_category": {"entry_count": len(approved_counter_category_map or {}), "evidence": counter_mapping_evidence},
            "approval_source": "caller-supplied JSON only; no source/host identity is inferred by this program",
        },
        "summary": {
            "reachable_templates": len(rows),
            "direct_heavyweapon_ids": len(hw_catalog),
            **_initializer_ammo_summary(hw_catalog),
            "emitted_kind0_heavyweapon_ids": len(emitted_hw_ids),
            "emitted_kind0_template_edges": emitted_hw_edges,
            "support_ids": len(support_catalog),
            "template_rows_with_smallarm_reference": sum(row["smallarm_candidate"] is not None for row in rows),
            "reachable_smallarm_kind1_field_rows": len(smallarm_kind1_fields),
            "reachable_smallarm_kind1_source_gate_open_rows": sum(item["source_kind1_emission_gate_open"] for item in smallarm_kind1_fields),
            "reachable_smallarm_sparse_host_field_projections": sum(item["host_sparse_patch"] is not None for item in smallarm_kind1_fields),
            "ammo_requests": sum(len(row["source_ammo_requests"]) for row in rows),
            "inventory_ammo_requests_FUN_006BD420": sum(len(row["native_inventory_consumer_FUN_006BD420"]["ammo_requests"]) for row in rows),
            "inventory_smallarm_weather_pending_FUN_006BD420": sorted(
                {item["source_template_id"] for item in weather_pending}),
            "inventory_hw_candidate_ids_FUN_006BD420": len(inventory_hw_rows_json),
            "inventory_smallarm_classes_FUN_006BD420": len(smallarm_candidate_lists),
            "ammo_source_status_counts": dict(ammo_status_counts),
            "smallarm_status_counts": dict(smallarm_status_counts),
            "host_packet_ids_resolved": sum(packet.get("host_packet_id") is not None
                                             for row in rows for packet in row["host_d40_packet_projection"]["packet_slots"]),
            "d40_paired_consumed_field_projections": len(rows),
            "d40_unresolved_host_packet_slots": sum(slot.get("host_status") != "HOST_RESOLVED"
                                                    for row in rows for slot in row["d40_host_consumed_field_projection"]["ammo_packet_fields"]["slots"]),
            "host_mapped_records": 0,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=Path("aio/db/derived/infantry/cmbs_equipment_wave27.json"))
    parser.add_argument("--ammo", type=Path, default=Path("aio/db/derived/equipment/cmbs_ammo_ghidra.json"))
    parser.add_argument("--primary-native-capture", type=Path, default=SOURCE_HW_NATIVE_CAPTURE,
                        help="official analyzed Ghidra capture containing primary_native_key_reader_rows for physical CMBS HeavyWeapon rows")
    parser.add_argument("--ghidra-url", default="http://127.0.0.1:8089")
    parser.add_argument("--context-a", type=int)
    parser.add_argument("--context-b", type=int)
    parser.add_argument("--approved-ammo-map", type=Path,
                        help="explicit mapping JSON: {approval:'APPROVED', source_to_host:{sourceID:hostID}, evidence:'...'}")
    parser.add_argument("--ammo-counter-map", type=Path,
                        default=Path("aio/db/derived/equipment/cmbs_ammo_counters_wave31.json"),
                        help="Wave31 exact counter-category view mapping; does not map Ammo record IDs")
    parser.add_argument("--smallarm-nested-key-evidence", type=Path,
                        default=SMALLARM_NESTED_KEY_EVIDENCE,
                        help="Wave33 exact paired +0x14 table-row evidence for reachable keys 70/71/76/79")
    parser.add_argument("--approved-equipment-maps", type=Path,
                        help="explicit JSON: {approval:'APPROVED', evidence:{smallarm,heavyweapon}, smallarm_source_to_host:{...}, heavyweapon_source_to_host:{...}}")
    parser.add_argument("--smallarm-kind1-only", action="store_true",
                        help="export only reachable smallarm +0/+0x14/+0x15C and counter-category projections; no Ghidra reads or other equipment rows")
    parser.add_argument("--smallarm-records", type=Path,
                        default=Path("aio/db/derived/equipment/cmbs_smallarm_records_wave71.json"),
                        help="smallarm records artifact whose d40_class_targets carry native/union ids")
    parser.add_argument("--output", type=Path, default=Path("aio/db/derived/infantry/cmbs_equipment_wave28.json"))
    args = parser.parse_args()
    if args.smallarm_kind1_only and args.output == Path("aio/db/derived/infantry/cmbs_equipment_wave28.json"):
        args.output = Path("aio/db/derived/infantry/cmbs_equipment_wave31.json")
    if args.output.resolve() in {args.catalog.resolve(), args.ammo.resolve(), args.primary_native_capture.resolve()}:
        parser.error("output must not overwrite an input catalog")
    catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
    try:
        counter_category_map, counter_mapping_evidence = _load_counter_category_mapping(args.ammo_counter_map)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    try:
        nested_key_map, nested_key_mapping_evidence = _load_smallarm_nested_key_mapping(args.smallarm_nested_key_evidence)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    if args.smallarm_kind1_only:
        mapping: dict[int, int] = {}
        mapping_evidence: str | None = None
        if args.approved_equipment_maps:
            mapping_doc = json.loads(args.approved_equipment_maps.read_text(encoding="utf-8"))
            if mapping_doc.get("approval") != "APPROVED" or not isinstance(mapping_doc.get("evidence"), dict):
                parser.error("equipment mapping input must declare approval='APPROVED' and evidence by domain")
            raw_map = mapping_doc.get("smallarm_source_to_host", {})
            if raw_map and not mapping_doc["evidence"].get("smallarm"):
                parser.error("nonempty smallarm_source_to_host requires evidence.smallarm")
            try:
                mapping = _parse_approved_mapping(raw_map, "smallarm_source_to_host")
            except ValueError as exc:
                parser.error(str(exc))
            if mapping_doc["evidence"].get("smallarm"):
                mapping_evidence = str(mapping_doc["evidence"]["smallarm"])
        result = build_smallarm_kind1_view(catalog, mapping, mapping_evidence,
                                           approved_counter_category_map=counter_category_map,
                                           counter_mapping_evidence=counter_mapping_evidence,
                                           exact_nested_key_map=nested_key_map,
                                           nested_key_mapping_evidence=nested_key_mapping_evidence)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"output": str(args.output), **result["summary"]}, ensure_ascii=False))
        return 0
    ammo_rows = load_table(args.ammo, "CMBS")
    try:
        primary_native_capture = json.loads(args.primary_native_capture.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(f"cannot load primary native HeavyWeapon capture: {exc}")
    approved_ammo_map: dict[int, int] = {}
    approved_smallarm_map: dict[int, int] = {}
    approved_heavyweapon_map: dict[int, int] = {}
    approval_evidence: dict[str, str] = {}
    if args.approved_ammo_map:
        mapping_doc = json.loads(args.approved_ammo_map.read_text(encoding="utf-8"))
        if (mapping_doc.get("approval") != "APPROVED" or not mapping_doc.get("evidence") or
                not isinstance(mapping_doc.get("source_to_host"), dict)):
            parser.error("Ammo mapping input must declare approval='APPROVED', evidence, and source_to_host")
        try:
            approved_ammo_map = _parse_approved_mapping(mapping_doc["source_to_host"], "Ammo source_to_host")
        except ValueError as exc:
            parser.error(str(exc))
        approval_evidence["ammo"] = str(mapping_doc["evidence"])
    if args.approved_equipment_maps:
        mapping_doc = json.loads(args.approved_equipment_maps.read_text(encoding="utf-8"))
        if mapping_doc.get("approval") != "APPROVED" or not isinstance(mapping_doc.get("evidence"), dict):
            parser.error("equipment mapping input must declare approval='APPROVED' and evidence by domain")
        for field, evidence_key, target in (("smallarm_source_to_host", "smallarm", approved_smallarm_map),
                                            ("heavyweapon_source_to_host", "heavyweapon", approved_heavyweapon_map)):
            raw_map = mapping_doc.get(field, {})
            if raw_map and not mapping_doc["evidence"].get(evidence_key):
                parser.error(f"nonempty {field} requires evidence.{evidence_key}")
            try:
                target.update(_parse_approved_mapping(raw_map, field))
            except ValueError as exc:
                parser.error(str(exc))
            if mapping_doc["evidence"].get(evidence_key):
                approval_evidence[evidence_key] = str(mapping_doc["evidence"][evidence_key])
    smallarm_class_targets = {}
    if args.smallarm_records and args.smallarm_records.is_file():
        records_doc = json.loads(args.smallarm_records.read_text(encoding="utf-8-sig"))
        if records_doc.get("schema") != "aio.cmx2.smallarm-records.v1":
            parser.error("--smallarm-records is not an aio.cmx2.smallarm-records.v1 artifact")
        smallarm_class_targets = records_doc.get("d40_class_targets") or {}
    result = build_equipment_view(catalog, ammo_rows, args.ghidra_url,
                                  args.context_a, args.context_b, approved_ammo_map,
                                  approved_smallarm_map, approved_heavyweapon_map, approval_evidence,
                                  counter_category_map, counter_mapping_evidence,
                                   nested_key_map, nested_key_mapping_evidence,
                                   primary_native_capture, smallarm_class_targets)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), **result["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
