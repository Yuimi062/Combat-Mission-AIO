#!/usr/bin/env python3
"""Inspect field dependencies of unresolved CMBS Ammo rows against key candidates.

Rows matched here are candidates by the captured persistent key at Ammo +0x10;
this report never assigns target identity or relaxes existing conversion guards.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
EQUIPMENT = ROOT / "db/derived/equipment"
SRC_CAPTURE = EQUIPMENT / "cmbs_ammo_ghidra.json"
HOST_CAPTURE = EQUIPMENT / "cmsf2_ammo_ghidra.json"
PRIMARY_BINDINGS = EQUIPMENT / "primary_ammo_slot_bindings.json"
FAMILY_OFFSETS = {
    "name_ordinals": [0x04, 0x08, 0x0C],
    "descriptor": [0x14],
    "class38": [0x38],
    "model_selector": [0x54],
    "counter_category": [0x58],
    "conditional_edges": [0x5C, 0x60, 0x64],
    "nonzero_unknown_guards": [0x48, 0x4C],
}


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def load_rows(path: Path) -> tuple[dict[str, Any], dict[int, tuple[int, dict[str, Any], bytes]]]:
    doc = read_json(path)
    rows: dict[int, tuple[int, dict[str, Any], bytes]] = {}
    if not isinstance(doc.get("rows"), list):
        raise ValueError(f"{path}: missing rows list")
    for pos, row in enumerate(doc["rows"]):
        ident = row.get("id")
        raw = bytes.fromhex(row.get("raw_hex", ""))
        if type(ident) is not int or ident in rows or len(raw) != 0x6C:
            raise ValueError(f"{path}: invalid or duplicate row at {pos}")
        if int(row.get("address", "0"), 16) != int(doc["base"], 16) + ident * int(doc["stride"]):
            raise ValueError(f"{path}: row {ident} address disagrees with captured geometry")
        rows[ident] = (pos, row, raw)
    if int(doc.get("stride", 0)) != 0x6C:
        raise ValueError(f"{path}: expected captured 0x6C Ammo stride")
    return doc, rows


def u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def s32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<i", raw, offset)[0]


def ref(path: str, pos: int | None = None) -> str:
    return f"{path}#/rows/{pos}" if pos is not None else path


def dictionary_value(doc: list[dict[str, Any]], index: int) -> dict[str, Any] | None:
    if 0 <= index < len(doc):
        item = doc[index]
        if item.get("source_index") == index and item.get("source_section") == "Name":
            return item
    return None


def projection(source_value: int, target_value: int, kind: str,
               detail: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "source_value": source_value,
        "target_value": target_value,
        "raw_equal": source_value == target_value,
        "classification": kind,
        "evidence": detail or {},
    }


def inspect(root: Path, all_active: bool = False) -> dict[str, Any]:
    primary = read_json(root / "db/derived/equipment/primary_ammo_slot_bindings.json")
    src_doc, src_rows = load_rows(root / "db/derived/equipment/cmbs_ammo_ghidra.json")
    host_doc, host_rows = load_rows(root / "db/derived/equipment/cmsf2_ammo_ghidra.json")
    source_names = read_json(root / "db/dictionaries/cmbs_names.json")
    host_names = read_json(root / "db/dictionaries/cmsf2_names.json")
    model_doc = read_json(root / "db/derived/equipment/cmbs_ammo_model_selectors.json")
    counters = read_json(root / "db/derived/equipment/cmbs_ammo_counters_wave31.json")
    class38 = read_json(root / "db/derived/equipment/cmbs_ammo_class38_rows_wave35.json")
    descriptor_plans = read_json(root / "db/derived/equipment/ammo_physical_descriptor_plans.json")
    src_desc_doc = read_json(root / "db/derived/equipment/cmbs_ammo_descriptor_views_wave32.json")
    host_desc_doc = read_json(root / "db/derived/equipment/cmsf2_ammo_descriptor_views_wave32.json")
    replacement_profile = read_json(root / ".tmp/toolchain-batch80-ammo-replacement-findings.json")
    class_fields = read_json(root / "db/derived/equipment/primary_class_code_field_bindings.json")
    selectors = read_json(root / "db/derived/equipment/primary_selector_field_bindings.json")
    scalar = read_json(root / "db/derived/equipment/primary_scalar_field_bindings.json")
    flags = read_json(root / "db/derived/equipment/primary_flag_field_bindings.json")

    source_by_key: dict[int, list[int]] = {}
    host_by_key: dict[int, list[int]] = {}
    for ident, (_, _, raw) in src_rows.items():
        source_by_key.setdefault(u32(raw, 0x10), []).append(ident)
    for ident, (_, _, raw) in host_rows.items():
        host_by_key.setdefault(u32(raw, 0x10), []).append(ident)

    mapped_binding_pos = {row["source_id"]: pos for pos, row in enumerate(primary.get("ammo_bindings", []))}
    mapped_bindings = {row["source_id"]: row for row in primary.get("ammo_bindings", [])}
    unmapped = {row["source_id"]: row for row in primary.get("unmapped_ammo_ids", [])}
    active_ids = sorted(set(mapped_bindings) | set(unmapped))
    selected_ids = active_ids if all_active else sorted(unmapped)
    counter_by_id = {row.get("source_ammo_id"): (pos, row)
                     for pos, row in enumerate(counters.get("rows", []))}
    class_by_id = {row.get("source_class38_index"): (pos, row)
                   for pos, row in enumerate(class38.get("class38_rows", []))}
    descriptor_plan_by_id = {row.get("source_descriptor_id"): (pos, row)
                             for pos, row in enumerate(descriptor_plans.get("rows", []))}
    src_descriptor_by_id = {row.get("id"): (i, row) for i, row in enumerate(src_desc_doc.get("rows", []))}
    host_descriptor_by_id = {row.get("id"): (i, row) for i, row in enumerate(host_desc_doc.get("rows", []))}
    model_views = {side: {row.get("id"): (i, row) for i, row in enumerate(model_doc.get(side, {}).get("views", []))}
                   for side in ("source", "host")}
    model_consumer_profile = primary.get("dependency_evidence", {}).get("model_counter_consumer_evidence", {})
    model_profile_source = model_consumer_profile.get("model_projection", {}).get("source", {})
    model_profile_host = model_consumer_profile.get("model_projection", {}).get("host", {})
    replacement_edges_by_parent = {row.get("source_parent_id"): row
                                   for row in replacement_profile.get("active_edges", [])}
    converted_children = {int(s): int(v["target_id"]) for s, v in mapped_bindings.items()}
    primary_descriptor_reuses: dict[int, list[dict[str, Any]]] = {}
    for pos, binding in enumerate(primary.get("ammo_bindings", [])):
        evidence = binding.get("descriptor_evidence", {})
        did = evidence.get("source_descriptor_id")
        if type(did) is int:
            primary_descriptor_reuses.setdefault(did, []).append({
                "source_ammo_id": binding.get("source_id"),
                "host_ammo_id": binding.get("target_id"),
                "target_descriptor_id": evidence.get("target_descriptor_id"),
                "nested_subview_equal": evidence.get("nested_subview_equal"),
                "nested_effect_equal_on_primary_consumer_offsets": evidence.get("nested_effect_equal_on_primary_consumer_offsets"),
                "binding_ref": f"db/derived/equipment/primary_ammo_slot_bindings.json#/ammo_bindings/{pos}",
            })
    name_path = "db/dictionaries/cmbs_names.json"
    host_name_path = "db/dictionaries/cmsf2_names.json"

    results = []
    for source_id in selected_ids:
        if source_id not in src_rows:
            raise ValueError(f"active source Ammo id {source_id} absent from exact capture")
        source_pos, source_row, source_raw = src_rows[source_id]
        key = u32(source_raw, 0x10)
        candidate_ids = host_by_key.get(key, [])
        current = mapped_bindings.get(source_id)
        current_class_projection = (current or {}).get("class_secondary_primary_projection", {})
        class_projection_ref = (
            f"db/derived/equipment/primary_ammo_slot_bindings.json#/ammo_bindings/"
            f"{mapped_binding_pos[source_id]}/class_secondary_primary_projection"
            if current_class_projection else None)
        source_ref = ref("db/derived/equipment/cmbs_ammo_ghidra.json", source_pos)
        candidate_rows = []
        for host_id in candidate_ids:
            host_pos, host_row, host_raw = host_rows[host_id]
            host_ref = ref("db/derived/equipment/cmsf2_ammo_ghidra.json", host_pos)
            word_diffs = [
                {"offset": f"0x{off:02X}", "source_u32": u32(source_raw, off),
                 "host_u32": u32(host_raw, off), "source_hex": source_raw[off:off + 4].hex(),
                 "host_hex": host_raw[off:off + 4].hex()}
                for off in range(0, 0x6C, 4) if source_raw[off:off + 4] != host_raw[off:off + 4]
            ]
            fields: dict[str, Any] = {}
            for off in FAMILY_OFFSETS["name_ordinals"]:
                si, hi = u32(source_raw, off), u32(host_raw, off)
                sn, hn = dictionary_value(source_names, si), dictionary_value(host_names, hi)
                same_ref = bool(sn and hn and sn.get("text") == hn.get("text")
                                and sn.get("translations", {}) == hn.get("translations", {}))
                fields[f"+0x{off:02X}"] = projection(
                    si, hi, "local_reference_equal" if same_ref else
                    ("raw_value_equal_only" if si == hi else "needs_name_consumer_or_remap"),
                    {"source_name": sn, "host_name": hn,
                     "source_ref": f"{name_path}#/{si}" if sn else None,
                     "host_ref": f"{host_name_path}#/{hi}" if hn else None})

            sdid, hdid = u32(source_raw, 0x14), u32(host_raw, 0x14)
            splan_entry = descriptor_plan_by_id.get(sdid)
            splan_pos, splan = splan_entry if splan_entry else (None, None)
            sdesc = src_descriptor_by_id.get(sdid)
            hdesc = host_descriptor_by_id.get(hdid)
            descriptor_equal = bool(sdesc and hdesc and sdesc[1].get("raw_hex") == hdesc[1].get("raw_hex"))
            descriptor_reuse_examples = primary_descriptor_reuses.get(sdid, [])
            fields["+0x14"] = projection(
                sdid, hdid, "existing_conversion_evidence" if splan and splan.get("target_descriptor_index") is not None
                else ("local_descriptor_view_equal" if descriptor_equal else
                      ("primary_cache_local_effect_reuse_examples_available" if descriptor_reuse_examples
                       else "descriptor_identity_or_consumer_projection_unknown")),
                {"source_descriptor_ref": f"db/derived/equipment/cmbs_ammo_descriptor_views_wave32.json#/rows/{sdesc[0]}" if sdesc else None,
                 "host_descriptor_ref": f"db/derived/equipment/cmsf2_ammo_descriptor_views_wave32.json#/rows/{hdesc[0]}" if hdesc else None,
                 "physical_descriptor_plan_ref": f"db/derived/equipment/ammo_physical_descriptor_plans.json#/rows/{splan_pos}" if splan_pos is not None else None,
                 "physical_plan_status": splan.get("status") if splan else "not_prepared",
                 "primary_cache_local_effect_reuse_examples": descriptor_reuse_examples,
                 "descriptor_view_raw_equal": descriptor_equal,
                 "nested_subview_indices": [sdesc[1].get("nested_view_index") if sdesc else None,
                                            hdesc[1].get("nested_view_index") if hdesc else None]})

            sc, hc = u32(source_raw, 0x38), u32(host_raw, 0x38)
            class_entry = class_by_id.get(sc)
            class_pos, class_row = class_entry if class_entry else (None, None)
            class_projection_matches = bool(
                current_class_projection and current.get("target_id") == host_id
                and current_class_projection.get("source_class38_index") == sc
                and current_class_projection.get("target_class38_index") == hc)
            fields["+0x38"] = projection(
                sc, hc, "existing_primary_initializer_projection" if class_projection_matches else
                ("raw_value_equal_only" if sc == hc else "needs_class38_consumer_and_host_identity"),
                {"source_class38_ref": f"db/derived/equipment/cmbs_ammo_class38_rows_wave35.json#/class38_rows/{class_pos}" if class_row else None,
                 "source_secondary_index": class_row.get("source_secondary_index") if class_row else None,
                 "target_class38_index": class_row.get("target_class38_index") if class_row else None,
                 "target_identity_status": class_row.get("target_identity_status") if class_row else "no_captured_source_class_row",
                 "class_consumer_projection_ref": "db/derived/equipment/cmbs_ammo_class38_rows_wave35.json#/class38_rows",
                 "primary_initializer_projection_ref": class_projection_ref if class_projection_matches else None,
                 "primary_initializer_scope": current_class_projection.get("scope") if class_projection_matches else None,
                 "global_class_mapping_inferred": False,
                 "whole_object_behavior_inferred": False})

            sm, hm = u32(source_raw, 0x54), u32(host_raw, 0x54)
            smv, hmv = model_views["source"].get(sm), model_views["host"].get(hm)
            model_equal = bool(smv and hmv and smv[1].get("kind_u32") == hmv[1].get("kind_u32") == 0
                               and smv[1].get("model_token_bytes_hex")
                               and smv[1].get("model_token_bytes_hex") == hmv[1].get("model_token_bytes_hex"))
            model_profile_matches = bool(model_equal
                and model_consumer_profile.get("schema") == "aio.primary-ammo-model-counter-consumer-evidence.v1"
                and str(sm) in model_profile_source and str(hm) in model_profile_host
                and model_profile_source[str(sm)].get("kind_u32") == 0
                and model_profile_host[str(hm)].get("kind_u32") == 0
                and model_profile_source[str(sm)].get("token_bytes_hex") == smv[1].get("model_token_bytes_hex")
                and model_profile_host[str(hm)].get("token_bytes_hex") == hmv[1].get("model_token_bytes_hex"))
            fields["+0x54"] = projection(
                sm, hm, "consumer_projection_evidence" if model_profile_matches else
                ("local_token_bytes_equal_only" if model_equal else "needs_supported_kind_token_pair"),
                {"source_model_view_ref": f"db/derived/equipment/cmbs_ammo_model_selectors.json#/source/views/{smv[0]}" if smv else None,
                 "host_model_view_ref": f"db/derived/equipment/cmbs_ammo_model_selectors.json#/host/views/{hmv[0]}" if hmv else None,
                 "source_kind": smv[1].get("kind_u32") if smv else None,
                 "host_kind": hmv[1].get("kind_u32") if hmv else None,
                 "source_token_hex": smv[1].get("model_token_bytes_hex") if smv else None,
                 "host_token_hex": hmv[1].get("model_token_bytes_hex") if hmv else None,
                 "host_token_uniqueness_not_required": True,
                 "primary_model_consumer_profile_ref": "db/derived/equipment/primary_ammo_slot_bindings.json#/dependency_evidence/model_counter_consumer_evidence/model_projection" if model_profile_matches else None,
                 "profile_scope": model_consumer_profile.get("scope") if model_profile_matches else None})

            scn, hcn = u32(source_raw, 0x58), u32(host_raw, 0x58)
            counter_entry = counter_by_id.get(source_id)
            counter_pos, counter = counter_entry if counter_entry else (None, {})
            cat_projected = (counter.get("status") == "COUNTER_FIELD_PROJECTED"
                             and counter.get("source_category") == scn
                             and counter.get("host_category") == hcn)
            fields["+0x58"] = projection(
                scn, hcn, "existing_conversion_evidence" if cat_projected else "needs_category_pair_or_consumer",
                {"source_ammo_counter_ref": f"db/derived/equipment/cmbs_ammo_counters_wave31.json#/rows/{counter_pos}" if counter_pos is not None else None,
                 "counter_projection_status": counter.get("status"),
                 "projected_host_category": counter.get("host_category"),
                 "host_ammo_candidate_id": host_id})

            edge_profile = replacement_edges_by_parent.get(source_id)
            edge_semantics = replacement_profile.get("native_semantics", {})
            for off in (0x5C, 0x60):
                sv, hv = s32(source_raw, off), s32(host_raw, off)
                fields[f"+0x{off:02X}"] = projection(
                    sv, hv, "signed_threshold_equal_only" if sv == hv else "signed_threshold_difference",
                    {"native_role": "threshold A" if off == 0x5C else "threshold B",
                     "native_condition": edge_semantics.get("source_shape"),
                     "source_host_same_signed_context_not_proved_by_row_equality": True,
                     "active_edge_ref": ".tmp/toolchain-batch80-ammo-replacement-findings.json#/active_edges" if edge_profile else None})
            source_child, host_child = u32(source_raw, 0x64), u32(host_raw, 0x64)
            child_binding = mapped_bindings.get(source_child)
            fields["+0x64"] = projection(
                source_child, host_child, "active_conditional_replacement_edge" if edge_profile else
                ("raw_replacement_id_equal_only" if source_child == host_child else "replacement_id_without_active_edge_closure"),
                {"native_role": "conditional replacement Ammo ID (+0x64)",
                 "active_primary_edge": edge_profile,
                 "mapped_child_target_candidate": child_binding.get("target_id") if child_binding else None,
                 "mapped_child_binding_ref": (f"db/derived/equipment/primary_ammo_slot_bindings.json#/ammo_bindings/{mapped_binding_pos[source_child]}"
                                               if child_binding else None),
                 "predicate_requires_same_signed_context_A_B": edge_semantics.get("same_input_condition"),
                 "no_edge_is_assumed_for_nonlisted_parent": edge_profile is None})

            for off in FAMILY_OFFSETS["nonzero_unknown_guards"]:
                sv, hv = u32(source_raw, off), u32(host_raw, off)
                fields[f"+0x{off:02X}"] = projection(
                    sv, hv, "raw_value_equal_only" if sv == hv else "nonzero_guard_state_unknown",
                    {"source_nonzero": bool(sv), "host_nonzero": bool(hv),
                     "no_guard_rewrite_authorized": True})

            candidate_rows.append({
                "host_ammo_id": host_id, "host_address": host_row["address"],
                "host_capture_ref": host_ref, "candidate_basis": "same captured Ammo persistent key at +0x10",
                "not_identity_assignment": True, "word_differences": word_diffs,
                "field_families": fields,
            })

        candidate_rows = candidate_rows or []
        source_fields: dict[str, Any] = {}
        for off in FAMILY_OFFSETS["name_ordinals"]:
            value = u32(source_raw, off)
            name = dictionary_value(source_names, value)
            source_fields[f"+0x{off:02X}"] = {
                "source_value": value,
                "source_name": name,
                "source_ref": f"{name_path}#/{value}" if name else None,
                "classification": "captured_name_dictionary_entry" if name else "name_namespace_unresolved",
            }
        source_descriptor_id = u32(source_raw, 0x14)
        source_descriptor = src_descriptor_by_id.get(source_descriptor_id)
        source_plan_entry = descriptor_plan_by_id.get(source_descriptor_id)
        source_plan_pos, source_plan = source_plan_entry if source_plan_entry else (None, None)
        source_fields["+0x14"] = {
            "source_value": source_descriptor_id,
            "descriptor_view_ref": (f"db/derived/equipment/cmbs_ammo_descriptor_views_wave32.json#/rows/{source_descriptor[0]}"
                                     if source_descriptor else None),
            "physical_plan_ref": (f"db/derived/equipment/ammo_physical_descriptor_plans.json#/rows/{source_plan_pos}"
                                  if source_plan_pos is not None else None),
            "physical_plan_status": source_plan.get("status") if source_plan else "not_prepared",
            "primary_cache_local_effect_reuse_examples": primary_descriptor_reuses.get(source_descriptor_id, []),
            "nested_subview_index": source_descriptor[1].get("nested_view_index") if source_descriptor else None,
            "classification": "source_descriptor_view_captured" if source_descriptor else "descriptor_view_not_captured",
        }
        source_class_id = u32(source_raw, 0x38)
        source_class_entry = class_by_id.get(source_class_id)
        source_class_pos, source_class = source_class_entry if source_class_entry else (None, None)
        source_fields["+0x38"] = {
            "source_value": source_class_id,
            "source_class38_ref": (f"db/derived/equipment/cmbs_ammo_class38_rows_wave35.json#/class38_rows/{source_class_pos}"
                                    if source_class_pos is not None else None),
            "source_secondary_index": source_class.get("source_secondary_index") if source_class else None,
            "target_class38_index": source_class.get("target_class38_index") if source_class else None,
            "target_identity_status": source_class.get("target_identity_status") if source_class else "no_captured_source_class_row",
            "classification": "raw class index only; consumer projection is not a class identity map",
            "primary_initializer_projection_ref": class_projection_ref,
            "primary_initializer_scope": current_class_projection.get("scope"),
            "global_class_mapping_inferred": False,
        }
        for off, label in ((0x54, "model_selector"), (0x58, "counter_category")):
            value = u32(source_raw, off)
            if off == 0x54:
                model_view = model_views["source"].get(value)
                source_fields[f"+0x{off:02X}"] = {
                    "source_value": value,
                    "source_view_ref": (f"db/derived/equipment/cmbs_ammo_model_selectors.json#/source/views/{model_view[0]}"
                                        if model_view else None),
                    "kind_u32": model_view[1].get("kind_u32") if model_view else None,
                    "token_bytes_hex": model_view[1].get("model_token_bytes_hex") if model_view else None,
                    "classification": "supported_kind0_token_view" if model_view else "selector_view_unsupported_or_uncaptured",
                }
            else:
                counter_entry = counter_by_id.get(source_id)
                counter_pos, counter = counter_entry if counter_entry else (None, {})
                source_fields[f"+0x{off:02X}"] = {
                    "source_value": value,
                    "source_counter_ref": f"db/derived/equipment/cmbs_ammo_counters_wave31.json#/rows/{counter_pos}" if counter_pos is not None else None,
                    "projected_host_category": counter.get("host_category"),
                    "status": counter.get("status"),
                    "classification": "category_field_projection_available" if counter.get("status") == "COUNTER_FIELD_PROJECTED"
                                      else "category_projection_unresolved",
                }
        for off in FAMILY_OFFSETS["conditional_edges"]:
            value = u32(source_raw, off)
            if off in (0x5C, 0x60):
                edge_semantics = replacement_profile.get("native_semantics", {})
                source_fields[f"+0x{off:02X}"] = {
                    "source_value_signed": s32(source_raw, off),
                    "native_role": "signed threshold A" if off == 0x5C else "signed threshold B",
                    "native_condition": edge_semantics.get("source_shape"),
                    "classification": "signed replacement predicate input; not child Ammo ID",
                }
                continue
            source_fields[f"+0x{off:02X}"] = {
                "source_value": value,
                "native_role": "conditional replacement Ammo ID (+0x64)",
                "active_edge_for_parent": replacement_edges_by_parent.get(source_id),
                "existing_target_ammo_candidate": converted_children.get(value),
                "classification": "conditional replacement ID; edge activation is separately scoped",
            }
        for off in FAMILY_OFFSETS["nonzero_unknown_guards"]:
            value = u32(source_raw, off)
            source_fields[f"+0x{off:02X}"] = {
                "source_value": value, "nonzero": bool(value),
                "classification": "nonzero_guard_state_unknown" if value else "zero_observed",
            }
        results.append({
            "source_ammo_id": source_id, "source_persistent_key": key,
            "source_address": source_row["address"], "source_capture_ref": source_ref,
            "source_unmapped_reason": unmapped.get(source_id, {}).get("reason"),
            "current_binding_ref": (f"db/derived/equipment/primary_ammo_slot_bindings.json#/ammo_bindings/{mapped_binding_pos[source_id]}"
                                    if source_id in mapped_bindings else None),
            "key_candidate_count": len(candidate_rows), "host_key_candidate_ids": [x["host_ammo_id"] for x in candidate_rows],
            "source_class38_index": u32(source_raw, 0x38),
            "source_class38_ref": (f"db/derived/equipment/cmbs_ammo_class38_rows_wave35.json#/class38_rows/{class_by_id[u32(source_raw,0x38)][0]}"
                                    if u32(source_raw, 0x38) in class_by_id else None),
            "source_descriptor_id": u32(source_raw, 0x14),
            "source_descriptor_plan_ref": (f"db/derived/equipment/ammo_physical_descriptor_plans.json#/rows/{descriptor_plan_by_id[u32(source_raw,0x14)][0]}"
                                           if u32(source_raw, 0x14) in descriptor_plan_by_id else None),
            "source_field_families": source_fields,
            "host_key_candidates": candidate_rows,
        })

    return {
        "schema": "aio.primary-ammo-candidate-dependencies.v1",
        "status": "static_candidates_only",
        "source": {"capture": "db/derived/equipment/cmbs_ammo_ghidra.json", "base": src_doc["base"], "stride": src_doc["stride"]},
        "host": {"capture": "db/derived/equipment/cmsf2_ammo_ghidra.json", "base": host_doc["base"], "stride": host_doc["stride"]},
        "selection": {"mode": "all-active" if all_active else "remaining-unmapped", "active_unique_ids": len(active_ids),
                      "selected_ids": selected_ids, "persistent_key_offset": "0x10"},
        "rule_catalog_refs": {
            "primary_ammo_slot_bindings": "db/derived/equipment/primary_ammo_slot_bindings.json#/ammo_bindings",
            "primary_class_code_fields": "db/derived/equipment/primary_class_code_field_bindings.json#/rules",
            "primary_selector_fields": "db/derived/equipment/primary_selector_field_bindings.json#/rules",
            "primary_scalar_fields": "db/derived/equipment/primary_scalar_field_bindings.json#/rules",
            "primary_flag_fields": "db/derived/equipment/primary_flag_field_bindings.json#/rules",
            "descriptor_plans": "db/derived/equipment/ammo_physical_descriptor_plans.json#/rows",
            "class38_catalog": "db/derived/equipment/cmbs_ammo_class38_rows_wave35.json#/class38_rows",
            "model_views": "db/derived/equipment/cmbs_ammo_model_selectors.json",
            "counter_rows": "db/derived/equipment/cmbs_ammo_counters_wave31.json#/rows",
            "namespaces": ["db/dictionaries/cmbs_names.json", "db/dictionaries/cmsf2_names.json"],
            "replacement_profile": ".tmp/toolchain-batch80-ammo-replacement-findings.json#/native_semantics",
            "primary_descriptor_local_reuse": "db/derived/equipment/primary_ammo_slot_bindings.json#/ammo_bindings/*/descriptor_evidence",
        },
        "scope_limits": [
            "Same persistent key produces candidate rows only; it does not assign Ammo identity.",
            "Raw field equality is reported separately from reference equality and consumer-backed projections.",
            "Class38+0x38 nonzero consumer/target identity remains unclosed; descriptor +0x14 does not imply nested subviews are equal.",
            "Conditional +0x5C/+0x60/+0x64 values are not interpreted as Ammo IDs absent a native condition/consumer proof.",
            "+0x48/+0x4C nonzero guard values remain unchanged and uninterpreted.",
        ],
        "candidates": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all-active", action="store_true", help="include currently mapped active IDs as comparison context")
    parser.add_argument("--output", type=Path, default=Path(".tmp/toolchain-batch87-primary-ammo-candidate-dependencies.json"))
    args = parser.parse_args()
    result = inspect(ROOT, args.all_active)
    output = args.output if args.output.is_absolute() else ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = {
        "output": str(output), "selected": len(result["candidates"]),
        "with_key_candidate": sum(bool(x["host_key_candidates"]) for x in result["candidates"]),
        "without_key_candidate": sum(not x["host_key_candidates"] for x in result["candidates"]),
        "source_class38_nonzero": sum(bool(x["source_class38_index"]) for x in result["candidates"]),
        "source_class38_indices": sorted({x["source_class38_index"] for x in result["candidates"]}),
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
