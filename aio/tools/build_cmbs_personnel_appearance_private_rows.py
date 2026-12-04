#!/usr/bin/env python3
"""Build evidence-complete CMBS appearance rows as private CMSF2 row payloads.

Each emitted row is a full 0xFF0 target-appearance payload assembled only from
fields whose source and host consumer semantics are captured:

* +0x00 is the allocated physical row index (self redirect) and +0x04 is an
  independent private scan key 0x140+ordinal. Native host keys are not row
  indexes (host row44 has key58), so the two fields are never conflated. The
  host reader scans the key column, then clamps the returned index; extending
  the scan end and raising the clamp immediate is part of the rebase contract;
* +0x08 is an allocated private Body Name directory index whose 0x40-byte
  payload and MDS aliases are CMBS source assets;
* the five 0x40-byte component strings are namespaced materialized source
  bitmap aliases, byte-identical host native keys, an empty sentinel, or an
  explicitly located source-absent key preserved verbatim;
* +0x14C is the host index of the unique byte-identical 0x14-stride key window;
* every 0x68 slot is source-preserved when all-zero; a nonzero slot is emitted
  only when its descriptor identity is either a byte-identical host native row
  or an explicitly allocated private descriptor row with a materialized CMBS
  source MDR, every signed prerequisite descriptor has a target identity, and
  every nonzero condition dword has a primary-kind0 target ordinal. All 0x24
  slot blocks are declared: the host consumer walks that whole span, so a
  binding is never withheld from the loader merely because of its slot number;
* a prerequisite keeps its source sign exactly once. A pass-2 allocation is an
  unsigned physical row index and the source sign is applied to it; a pass-1
  host-native reuse value already carries the sign and is written unchanged.
  ``mapped_prerequisites`` records the resolved value that reaches the wire, so
  the metadata can never disagree with the payload.

Condition dwords are primary-table row ordinals compared against the soldier's
own tagged primary object (+0xEC gate, then +0x2C). The only accepted
translation is the primary owner's ``aio.primary-native-row-bindings.v1``
resolutions (host_native_row or private_row_complete); an unresolved ordinal
keeps the row blocked because zeroing a dword inverts the consumer's
"first condition zero means unconditional" rule.

Unresolved fields are reported, never zero-filled.

This module does not edit C++ and does not allocate runtime rows by itself; it
emits the payloads, identities and the exact native rebase requirements that
the middleware owner implements.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import convert_cmbs_personnel_appearance as appearance

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_appearance_private_rows.json"
SCHEMA = "aio.cmx2.personnel-appearance-private-rows.v1"
VARIANT_OFFSET = 0x14C
SLOT_OFFSET = 0x150
SLOT_STRIDE = 0x68
SLOT_COUNT = 0x24  # Every 0x68 block of the 0xFF0 row. CMSF2 FUN_006A3050 walks this whole span
                   # (`006a343f CMP ECX,0x24` / `006a3442 JL`, exiting early at `006a30a7 JZ` when
                   # a block's +0x00 item index is zero), so no smaller count is a layout fact.
BODY_NAME_PAYLOAD_BYTES = 0x40
BODY_NAME_STEM_BYTES = 0x30
BODY_NAME_SUFFIX_BYTES = 0x10
BODY_NAME_STRIDE = 0x44
BODY_NAME_BASE = 0x00B60634
HOST_BODY_NAME_WINDOW_BASE = 0x00B686C4
DESCRIPTOR_PAYLOAD_BYTES = 0x38
DESCRIPTOR_NAME_OFFSET = 0x08
DESCRIPTOR_NAME_BYTES = 0x28
DESCRIPTOR_NAME_END = 0x30
PRIVATE_PROFILE_RESULT_BASE = 0x140
TARGET_STEM_PREFIX = "aio_cmbs_"
TARGET_DESCRIPTOR_PREFIX = "aio_cmbs_ps_"
STRING_ROLE_OFFSETS = {
    "uniform_default": 0x00C,
    "boots_default": 0x04C,
    "headgear_attachment_key": 0x08C,
    "chinstrap_attachment_key": 0x0CC,
    "optional_headset_key": 0x10C,
}
OVERRIDE_ROLE_BY_OFFSET = {0x08C: "headgear_override_input", 0x0CC: "chinstrap_override_input"}
OVERRIDE_LABEL_BY_PREFIX = {1: "chinstrap", 2: "headgear"}
PREFIX_TABLE_SOURCE = 0x00B66B10
PREFIX_TABLE_HOST = 0x00B68500
PREFIX_TABLE_STRIDE = 0x20


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _source_fields_export(root: Path) -> dict[str, Any]:
    path = root / "analysis/cmbs_source_fields_result_rows.json"
    if not path.is_file():
        path = root / "source/source_fields/cmbs_source_fields.json"
    if not path.is_file():
        raise ValueError("private appearance rows require the shared source-fields export")
    export = _load(path)
    if not isinstance(export, dict) or not isinstance(export.get("records"), list):
        raise ValueError("source-fields export has no records list")
    return export


def _option_descriptor_payloads(root: Path) -> dict[int, dict[str, Any]]:
    """Rebuild each referenced option descriptor's 0x38 native payload.

    The shared export emits the option control as the canonical 8-byte
    key/override window and the option item as the consumer name window at
    control+8. The descriptor payload is therefore control(8) + item[0:0x30]:
    name 0x28, seven gate bytes and the payload byte at +0x37. The alias pair
    addresses are checked so the concatenation is not a guess.
    """
    export = _source_fields_export(root)
    controls: dict[int, dict[str, Any]] = {}
    items: dict[int, dict[str, Any]] = {}
    for record in export["records"]:
        if not isinstance(record, dict):
            continue
        entity = record.get("entity_type")
        index = record.get("source_index")
        if type(index) is not int or entity not in (
                "personnel_appearance_option_control", "personnel_appearance_option_item"):
            continue
        raw_hex = record.get("raw_bytes")
        if not isinstance(raw_hex, str):
            raise ValueError(f"option {entity} index {index} lacks raw bytes")
        row = {"raw": bytes.fromhex(raw_hex), "ref": record}
        (controls if entity.endswith("_control") else items)[index] = row
    payloads: dict[int, dict[str, Any]] = {}
    for index in sorted(set(controls) | set(items)):
        control = controls.get(index)
        item = items.get(index)
        if control is None or item is None:
            raise ValueError(f"option descriptor index {index} lacks its control/item pair")
        if int(str(item["ref"].get("raw_va", "0")), 16) != (
                int(str(control["ref"].get("raw_va", "0")), 16) + 8):
            raise ValueError(f"option descriptor index {index} item window is not control+8")
        control_raw, item_raw = control["raw"], item["raw"]
        if len(control_raw) != 8 or len(item_raw) < DESCRIPTOR_NAME_END:
            raise ValueError(f"option descriptor index {index} window geometry is unexpected")
        name_field = item_raw[:DESCRIPTOR_NAME_BYTES]
        name_end = name_field.find(b"\0")
        if name_end < 0:
            raise ValueError(f"option descriptor index {index} name lacks a NUL")
        payload = control_raw + item_raw[:DESCRIPTOR_NAME_END]
        if len(payload) != DESCRIPTOR_PAYLOAD_BYTES:
            raise ValueError(f"option descriptor index {index} payload is not 0x38 bytes")
        payloads[index] = {
            "source_option_item_index": index,
            "source_descriptor_index": index,
            "persistent_key_u32": int.from_bytes(control_raw[0:4], "little"),
            "prefix_index_u32": int.from_bytes(control_raw[4:8], "little"),
            "resource_name": name_field[:name_end].decode("ascii"),
            "gate_flags_hex": item_raw[0x28:0x2F].hex(),
            "tail_byte_0x37_hex": item_raw[0x2F:0x30].hex(),
            "source_payload_hex": payload.hex(),
            "source_control_ref": f"analysis/cmbs_source_fields_result_rows.json#/records/{export['records'].index(control['ref'])}",
            "source_item_ref": f"analysis/cmbs_source_fields_result_rows.json#/records/{export['records'].index(item['ref'])}",
        }
    return payloads


def _native_bases(host_capture: dict[str, Any]) -> dict[str, Any]:
    scan = host_capture.get("appearance_native_key_reader_scan")
    if not isinstance(scan, dict):
        raise ValueError("host capture lacks the appearance reader scan")
    rows = scan.get("reader_observed_entry_count")
    base = scan.get("prefix_origin_address")
    if type(rows) is not int or rows <= 0 or not isinstance(base, str):
        raise ValueError("host appearance reader scan geometry is unexpected")
    keys = []
    for index, entry in enumerate(scan.get("entries") or []):
        if (not isinstance(entry, dict) or entry.get("reader_index") != index
                or int(str(entry.get("prefix_address", "0")), 16)
                != int(base, 16) + index * appearance.PREFIX_STRIDE):
            raise ValueError("host appearance reader scan is not a complete ordered scan")
        keys.append(entry.get("persistent_key_u32"))
    if len(keys) != rows or len(set(keys)) != rows:
        raise ValueError("host appearance reader keys are not unique")
    windows = scan.get("referenced_body_name_consumer_windows")
    if (not isinstance(windows, dict) or int(str(windows.get("base", "0")), 16) != HOST_BODY_NAME_WINDOW_BASE
            or windows.get("stride_bytes") != BODY_NAME_STRIDE
            or windows.get("read_length_bytes") != BODY_NAME_STRIDE):
        raise ValueError("body-name consumer window geometry is unexpected")
    body_entries = windows.get("entries")
    if not isinstance(body_entries, list):
        raise ValueError("body-name consumer windows are missing")
    body_indices = sorted(entry.get("index") for entry in body_entries if isinstance(entry, dict))
    if body_indices != list(range(len(body_entries))):
        raise ValueError("body-name consumer windows are not the contiguous observed native rows")
    descriptor = host_capture.get("descriptor_native_key_reader_scan")
    if (not isinstance(descriptor, dict)
            or int(str(descriptor.get("base", "0")), 16) != 0x00B69E04
            or descriptor.get("stride_bytes") != 0x3C):
        raise ValueError("host descriptor reader scan geometry is unexpected")
    descriptor_rows = descriptor.get("reader_scan_entry_count")
    descriptor_entries = descriptor.get("entries")
    if (type(descriptor_rows) is not int
            or not isinstance(descriptor_entries, list)
            or len(descriptor_entries) != descriptor_rows
            or any(entry.get("index") != index for index, entry in enumerate(descriptor_entries))):
        raise ValueError("host descriptor reader scan is not a complete ordered domain")
    descriptor_keys = {entry.get("key_u32") for entry in descriptor_entries}
    if len(descriptor_keys) != descriptor_rows:
        raise ValueError("host descriptor reader keys are not unique")
    return {
        "appearance_rows": rows,
        "appearance_prefix_base": int(base, 16),
        "appearance_keys": keys,
        "appearance_prefix_stride": appearance.PREFIX_STRIDE,
        "body_name_native_rows": len(body_entries),
        "descriptor_rows": descriptor_rows,
        "descriptor_keys": descriptor_keys,
    }


def _selector_contexts(root: Path) -> dict[int, list[dict[str, Any]]]:
    projection = _load(root / appearance.DEFAULT_PROFILE_PROJECTION.relative_to(appearance.ROOT))
    contexts: dict[int, list[dict[str, Any]]] = {}
    for profile in projection.get("source_fallback_profiles", []):
        if not isinstance(profile, dict):
            continue
        active = profile.get("active_selector_count")
        selectors = profile.get("selectors", [])
        if type(active) is not int or not isinstance(selectors, list):
            raise ValueError("source profile selector metadata is malformed")
        for selector in selectors:
            if not isinstance(selector, dict):
                continue
            index = selector.get("selector_index")
            result = selector.get("result_dword", {}).get("source_value")
            if type(index) is not int or not 0 <= index < active:
                continue
            if type(result) is not int or result <= 0:
                continue
            contexts.setdefault(result, []).append({
                "source_profile_definition_index": profile.get("source_profile_definition_index"),
                "selector_index": index,
                "source_record_offset_bytes": selector.get("source_record_offset_bytes"),
                "source_address": selector.get("source_address"),
                "source_result_id": result,
                "predicates": {
                    name: selector.get("predicates", {}).get(name, {}).get("source_value")
                    for name in ("first", "second", "third", "fourth")},
            })
    for rows in contexts.values():
        rows.sort(key=lambda item: (item["source_profile_definition_index"], item["selector_index"]))
    return contexts


def _string_target(source_field: bytes, target_value: str) -> bytes:
    encoded = target_value.encode("ascii")
    if len(encoded) >= appearance.STRING_BYTES:
        raise ValueError("target component alias does not fit the 0x40-byte field")
    target = encoded + b"\0" + source_field[len(encoded) + 1:]
    if len(target) != appearance.STRING_BYTES:
        raise ValueError("target component field width is not exactly 0x40 bytes")
    return target


def _candidate_binding(candidate: dict[str, Any] | None, *, role: str, source_key: str,
                       catalog_ref: str | None,
                       materialized_by_source: dict[str, tuple[int, dict[str, Any]]] | None = None,
                       skin_output_dir: str | None = None) -> dict[str, Any] | None:
    if candidate is None:
        return {"role": role, "source_value": source_key, "status": "CATALOG_ENTRY_ABSENT",
                "target_value": None}
    selected = [row for row in candidate.get("selected_archive_candidates") or []
                if isinstance(row, dict)]
    primary = [row for row in selected
               if row.get("role") in ("native_index_0", "native_base_key")]
    materialized_by_source = materialized_by_source or {}
    target_value = None
    primary_asset = None
    if len(primary) == 1:
        joined = materialized_by_source.get(str(primary[0].get("source_filename") or "").casefold())
        if joined is not None:
            asset_index, asset = joined
            if asset.get("status") == "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED":
                target_name = str(asset.get("target_filename") or "")
                if target_name.casefold().endswith(".bmp"):
                    target_value = target_name[:-4]
                    primary_asset = {
                        **asset,
                        "materialized_assets_ref": (
                            f"{catalog_ref.rsplit('#', 1)[0]}#/materialized_assets/{asset_index}"
                            if catalog_ref else None),
                        "source_materialized_path": (
                            f"{skin_output_dir}/{asset.get('target_path')}"
                            if skin_output_dir else asset.get("target_path")),
                        "target_pack_path": f"assets/textures/{target_name}",
                    }
    pack_assets = []
    for row in selected:
        joined = materialized_by_source.get(str(row.get("source_filename") or "").casefold())
        if joined is None:
            continue
        asset_index, asset = joined
        if asset.get("status") != "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED":
            continue
        pack_assets.append({
            "source_filename": asset.get("source_filename"),
            "source_materialized_path": (
                f"{skin_output_dir}/{asset.get('target_path')}"
                if skin_output_dir else asset.get("target_path")),
            "target_pack_path": f"assets/textures/{asset.get('target_filename')}",
            "size_bytes": asset.get("size_bytes"),
            "status": asset.get("status"),
            "materialized_assets_ref": (
                f"{catalog_ref.rsplit('#', 1)[0]}#/materialized_assets/{asset_index}"
                if catalog_ref else None),
        })
    return {
        "role": role,
        "source_value": source_key,
        "target_value": target_value,
        "status": ("NAMESPACED_MATERIALIZED_SOURCE_BITMAP_ALIAS" if target_value
                   else "SOURCE_BITMAP_CANDIDATE_ABSENT_OR_UNMATERIALIZED"),
        "target_lookup_key": target_value,
        "materialized": primary_asset is not None,
        "primary_asset": primary_asset,
        "materialized_candidates": selected,
        "pack_assets": pack_assets,
        "missing_base_requirement": candidate.get("missing_base_requirement"),
        "catalog_ref": catalog_ref,
        "runtime_winner": "UNKNOWN",
    }


def _skin_bindings(skin_catalog: dict[str, Any] | None, skin_catalog_ref: str | None,
                   source_raw: bytes, result_id: int,
                   skin_output_dir: str | None = None,
                   absent_evidence: dict[str, Any] | None = None
                   ) -> tuple[dict[int, dict[str, Any]], list[str], list[dict[str, Any]]]:
    issues: list[str] = []
    bindings: dict[int, dict[str, Any]] = {}
    pack_assets: list[dict[str, Any]] = []
    if skin_catalog is None:
        return bindings, ["skin_catalog_not_supplied"], pack_assets
    row = appearance._catalog_row(skin_catalog.get("component_key_candidate_sets"),
                                  "source_profile_result_id", result_id, "source skin")
    if row.get("consumer_window_raw_hex") != source_raw[:appearance.PREFIX_BYTES].hex():
        raise ValueError(f"skin catalog result {result_id} consumer window differs from the source row")
    catalog_ref = f"{skin_catalog_ref}#/component_key_candidate_sets" if skin_catalog_ref else None
    materialized_by_source: dict[str, tuple[int, dict[str, Any]]] = {}
    for asset_index, asset in enumerate(skin_catalog.get("materialized_assets") or []):
        if not isinstance(asset, dict):
            continue
        key = str(asset.get("source_filename") or "").casefold()
        if key:
            materialized_by_source.setdefault(key, (asset_index, asset))
    # Direct component consumers: +0x0C, +0x4C and the +0x10C compare branch.
    for role, offset in ((("uniform_default"), 0x0C), (("boots_default"), 0x4C)):
        source_key = appearance._cstring(source_raw, offset, appearance.STRING_BYTES, role)
        matches = [candidate for candidate in row.get("bitmap_key_results") or []
                   if candidate.get("role") == role and candidate.get("source_value") == source_key]
        if len(matches) != 1:
            issues.append(f"skin_catalog_lacks_{role}_key")
            continue
        binding = _candidate_binding(matches[0], role=role, source_key=source_key,
                                     catalog_ref=catalog_ref,
                                     materialized_by_source=materialized_by_source,
                                     skin_output_dir=skin_output_dir)
        bindings[offset] = binding
        if binding["target_value"] is None:
            issues.append(f"{role}_bitmap_not_materialized")
    # Optional headset string: only projected when the captured field is nonempty.
    headset_key = appearance._cstring(source_raw, 0x10C, appearance.STRING_BYTES, "optional_headset_key")
    if headset_key:
        matches = [candidate for candidate in row.get("bitmap_key_results") or []
                   if candidate.get("role") == "compare_branch_slot"
                   and candidate.get("source_value") == headset_key]
        if len(matches) != 1:
            issues.append("skin_catalog_lacks_optional_headset_key")
        else:
            binding = _candidate_binding(matches[0], role="optional_headset_key",
                                         source_key=headset_key, catalog_ref=catalog_ref,
                                         materialized_by_source=materialized_by_source,
                                         skin_output_dir=skin_output_dir)
            bindings[0x10C] = binding
            if binding["target_value"] is None:
                issues.append("optional_headset_bitmap_not_materialized")
    else:
        bindings[0x10C] = {"role": "optional_headset_key", "source_value": "",
                           "target_value": "", "status": "EMPTY_SENTINEL_PRESERVED",
                           "catalog_ref": catalog_ref}
    # Attachment override inputs: +0x8C / +0xCC.
    for offset, role in OVERRIDE_ROLE_BY_OFFSET.items():
        source_key = appearance._cstring(source_raw, offset, appearance.STRING_BYTES, role)
        label = ("headgear_attachment_key" if offset == 0x8C else "chinstrap_attachment_key")
        if not source_key:
            bindings[offset] = {"role": label, "source_value": "",
                                "target_value": "", "status": "EMPTY_SENTINEL_PRESERVED",
                                "catalog_ref": catalog_ref}
            continue
        matches = [candidate for candidate in row.get("conditional_attachment_override_bitmap_candidates") or []
                   if candidate.get("role") == role and candidate.get("source_value") == source_key]
        if len(matches) != 1:
            issues.append(f"skin_catalog_lacks_{role}_key")
            continue
        binding = _candidate_binding(matches[0], role=label, source_key=source_key,
                                     catalog_ref=catalog_ref,
                                     materialized_by_source=materialized_by_source,
                                     skin_output_dir=skin_output_dir)
        binding["consumed_when_attachment_label_matches"] = (
            "headgear" if offset == 0x8C else "chinstrap")
        bindings[offset] = binding
        if binding["target_value"] is None:
            # The source key itself is absent from the source archives. Keep the
            # request inside the AIO namespace so a host/third-party file with the
            # bare source name cannot satisfy it; the engine's own open-miss path
            # (validated below) yields its 2x2 fallback and leaves the image
            # open-success byte clear. No file is invented and the absence stays
            # explicit in the document.
            absent_key = appearance.ABSENT_KEY_PREFIX + source_key
            try:
                absent_bytes = absent_key.encode("ascii")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    f"{label} source key is not ASCII and cannot be namespaced") from exc
            if len(absent_bytes) >= appearance.STRING_BYTES:
                raise ValueError(
                    f"{label} namespaced absent key does not fit the 0x40-byte field: "
                    f"{absent_key!r}")
            if absent_key == source_key or not absent_key.startswith(appearance.ABSENT_KEY_PREFIX):
                raise ValueError(f"{label} absent key is not isolated in the AIO namespace")
            binding["target_value"] = absent_key
            binding["target_lookup_key"] = absent_key
            binding["status"] = "SOURCE_ASSET_ABSENT_AIO_NAMESPACED_KEY"
            binding["source_asset_missing"] = True
            binding["materialized"] = False
            binding["primary_asset"] = None
            binding["pack_assets"] = []
            binding["missing_candidates"] = matches[0].get("candidate_lookup_names")
            binding["explicit_absence_state"] = (
                "REQUEST_MISSES_IN_AIO_NAMESPACE_ENGINE_BUILDS_2X2_FALLBACK_IMAGE")
            if absent_evidence is None:
                raise ValueError(
                    f"{label} needs the captured native absent-key reader evidence before a "
                    "source-absent key can be emitted")
            binding["native_absent_reader"] = {
                "schema": absent_evidence.get("schema"),
                "claim": absent_evidence.get("claim"),
                "evidence_ref": "#/appearance_absent_key_reader_evidence",
                "host_open_call": absent_evidence["host"]["open_call"],
                "host_miss_path": list(absent_evidence["host"]["miss_path"]),
                "host_reader_miss_branch": list(
                    absent_evidence["host"]["reader_miss_branch"]),
                "host_fallback_function": absent_evidence["host"]["fallback"]["function"],
                "source_open_call": absent_evidence["source"]["open_call"],
                "source_miss_path": list(absent_evidence["source"]["miss_path"]),
                "source_reader_miss_branch": list(
                    absent_evidence["source"]["reader_miss_branch"]),
                "source_fallback_function": absent_evidence["source"]["fallback"]["function"],
                "missing_state": absent_evidence["missing_state"],
            }
    for binding in bindings.values():
        pack_assets.extend(binding.get("pack_assets") or [])
    return bindings, issues, pack_assets


def _body_alias_family(body_catalog: dict[str, Any] | None, body_catalog_ref: str | None,
                       source_stem: str) -> dict[str, Any]:
    if body_catalog is None:
        return {"status": "BODY_CATALOG_NOT_SUPPLIED", "aliases": []}
    bases = [row for row in body_catalog.get("source_assets_materialized") or []
             if isinstance(row, dict) and row.get("source_body_stem") == source_stem]
    if len(bases) != 1 or bases[0].get("source_lookup_key") != source_stem + ".mds":
        return {"status": "BODY_BASE_MDS_NOT_UNIQUELY_MATERIALIZED", "aliases": []}
    base = bases[0]
    if (base.get("source_parse_status") != "PARSED_SOURCE_STRUCTURE_ONLY"
            or base.get("source_parse_consumed_bytes") != base.get("size_bytes")
            or base.get("source_parse_payload_size") != base.get("size_bytes")):
        return {"status": "BODY_BASE_MDS_PARSE_INCOMPLETE", "aliases": []}
    target_stem = TARGET_STEM_PREFIX + source_stem
    family = [{
        "source_lookup_key": base["source_lookup_key"],
        "target_lookup_key": target_stem + ".mds",
        "target_relative_path": f"aliases/models/{target_stem}.mds",
        "size_bytes": base.get("size_bytes"),
        "source_catalog_ref": (f"{body_catalog_ref}#/source_assets_materialized/{body_catalog['source_assets_materialized'].index(base)}"
                               if body_catalog_ref else None),
        "source_mds_path": base.get("output_relative_path"),
        "payload_transformation": "exact CMBS source MDS bytes; filename alias only",
    }]
    lods = [(index, row) for index, row in enumerate(body_catalog.get("lod_mds_candidates") or [])
            if isinstance(row, dict) and row.get("selected_base_candidate") == source_stem
            and row.get("output_relative_path")]
    ordinals = [row.get("lod_ordinal") for _, row in lods]
    if sorted(ordinals) != list(range(1, len(ordinals) + 1)):
        return {"status": "BODY_LOD_ORDINALS_NOT_CONTIGUOUS", "aliases": []}
    for index, row in lods:
        suffix = "-lod-" + str(row["lod_ordinal"])
        if (row.get("native_generated_suffix") != suffix
                or row.get("source_lookup_key") != source_stem + suffix + ".mds"):
            return {"status": "BODY_LOD_ALIAS_WOULD_CHANGE_NATIVE_FAMILY", "aliases": []}
        family.append({
            "source_lookup_key": row["source_lookup_key"],
            "target_lookup_key": target_stem + suffix + ".mds",
            "target_relative_path": f"aliases/models/{target_stem}{suffix}.mds",
            "size_bytes": row.get("size_bytes"),
            "source_catalog_ref": (f"{body_catalog_ref}#/lod_mds_candidates/{index}"
                                   if body_catalog_ref else None),
            "source_mds_path": row.get("output_relative_path"),
            "payload_transformation": "exact CMBS source MDS bytes; filename alias only",
        })
    return {"status": "CMBS_SOURCE_BODY_ALIAS_FAMILY_READY", "source_stem": source_stem,
            "target_stem": target_stem, "aliases": family}


def _descriptor_asset(bindings: dict[str, Any] | None, source_id: int) -> dict[str, Any] | None:
    if not isinstance(bindings, dict):
        return None
    row = bindings.get(str(source_id)) or bindings.get(source_id)
    return row if isinstance(row, dict) else None


def _stage_body_aliases(family: dict[str, Any], source_dir: str | None,
                        output_dir: str | None) -> list[dict[str, Any]]:
    staged = []
    for alias in family.get("aliases") or []:
        entry = dict(alias)
        if output_dir:
            source = Path(source_dir or ".") / str(alias.get("source_mds_path") or "")
            if not source.is_file():
                raise ValueError(f"body alias source is unavailable: {source}")
            target = Path(output_dir) / str(alias["target_relative_path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            entry["staged_path"] = str(target)
            entry["sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
        entry["target_pack_path"] = "assets/personnel_body/" + str(alias["target_relative_path"])
        staged.append(entry)
    return staged


def _descriptor_bindings_from_catalog(catalog: dict[str, Any], output_dir: str
                                        ) -> dict[str, dict[str, Any]]:
    bindings: dict[str, dict[str, Any]] = {}
    for model in catalog.get("models") or []:
        descriptor_id = model.get("source_static_equipment_descriptor_id")
        if type(descriptor_id) is not int:
            continue
        textures = []
        for texture in catalog.get("textures") or []:
            if descriptor_id in (texture.get("source_static_equipment_descriptor_ids") or []):
                textures.append({
                    "source_filename": texture.get("source_filename"),
                    "target_filename": texture.get("target_filename"),
                    "source_materialized_path": str(Path(output_dir) / (texture.get("target_path") or "")),
                    "target_pack_path": f"assets/textures/{texture.get('target_filename')}",
                    "size_bytes": texture.get("size_bytes"),
                    "status": texture.get("status"),
                })
        bindings[str(descriptor_id)] = {
            "source_static_equipment_descriptor_id": descriptor_id,
            "target_filename": model.get("target_filename"),
            "target_pack_path": f"assets/models/{model.get('target_filename')}",
            "source_materialized_path": str(Path(output_dir) / (model.get("target_path") or "")),
            "status": model.get("status"),
            "textures": textures,
        }
    return bindings


def _materialize_option_descriptors(root: Path, option_rows: dict[int, dict[str, Any]],
                                    descriptor_ids: set[int], output_dir: Path,
                                    manifest_path: Path,
                                    tag_context: str | None = None) -> dict[str, dict[str, Any]]:
    """Build the static-equipment projection for captured option descriptors and
    materialize their MDR/TXT assets through the existing personnel asset tool."""
    if not descriptor_ids:
        return {}
    projection_path = root / "db/derived/infantry/cmbs_personnel_static_equipment_wave57.json"
    template_projection = _load(projection_path)
    templates = template_projection["source_descriptors"]["entries"]
    prefix_templates: dict[int, dict[str, Any]] = {}
    for value in templates.values():
        prefix_templates.setdefault(value.get("source_attachment_lookup_index"), value)
    prefix_rows = template_projection["source_descriptors"].get("prefix_lookup_rows") or []
    prefix_labels = {row.get("index"): row.get("label") for row in prefix_rows}
    entries: dict[str, dict[str, Any]] = {}
    appearances = []
    for descriptor_id in sorted(descriptor_ids):
        row = option_rows.get(descriptor_id)
        if not row:
            raise ValueError(f"descriptor {descriptor_id} has no captured option-item window")
        stem = row["resource_name"]
        prefix_index = row["prefix_index_u32"]
        label = stem if prefix_index == 0 else prefix_labels.get(prefix_index)
        if not label:
            raise ValueError(f"descriptor {descriptor_id}: prefix index {prefix_index} has no captured label")
        template = prefix_templates.get(prefix_index) or prefix_templates.get(0)
        if not template:
            raise ValueError(f"descriptor {descriptor_id}: no captured attachment evidence for prefix {prefix_index}")
        entries[str(descriptor_id)] = {
            "source_static_equipment_descriptor_id": descriptor_id,
            "resource_name": stem,
            "source_attachment_lookup_index": prefix_index,
            "source_attachment_lookup_label": label,
            "source_attachment_lookup_label_source": "descriptor_prefix_table_row",
            "source_attachment_lookup_label_ref": f"analysis/porting_wave55_native_cmbs.json#/source_descriptors/prefix_lookup_rows/{prefix_index}",
            "source_attachment_lookup_label_semantics": (
                "prefix index 0 selects the descriptor name field; a nonzero index selects the "
                "0x20-stride prefix-table label; the MDR resource name stays the descriptor name field"),
            "attachment_lookup_evidence": template.get("attachment_lookup_evidence"),
            "primary_source_filename": stem + ".mdr",
            "primary_native_lookup_key": stem + ".mdr",
            "fallback_native_lookup_key": stem + ".txt",
            "source_descriptor_ref": row.get("source_item_ref"),
        }
        appearances.append({
            "source_appearance_result_id": 0,
            "equipment_records": [{
                "source_static_equipment_descriptor_id": descriptor_id,
                "source_resource_status": "RESOURCE_NAME_CAPTURED",
                "source_resource_name": stem,
                "source_attachment_lookup_index": prefix_index,
                "source_attachment_lookup_label": label,
                "source_attachment_lookup_label_source": "descriptor_prefix_table_row",
                "source_attachment_lookup_label_ref": f"analysis/porting_wave55_native_cmbs.json#/source_descriptors/prefix_lookup_rows/{prefix_index}",
                "source_attachment_lookup_label_semantics": (
                    "prefix index 0 selects the descriptor name field; a nonzero index selects the "
                    "0x20-stride prefix-table label; the MDR resource name stays the descriptor name field"),
                "primary_native_lookup_key": stem + ".mdr",
                "primary_source_filename": stem + ".mdr",
                "fallback_native_lookup_key": stem + ".txt",
                "source_resource_ref": row.get("source_item_ref"),
                "source_descriptor_ref": row.get("source_item_ref"),
                "slot_index": 0,
            }],
        })
    projection = {
        "schema": "aio.cmx2.personnel-static-equipment-source-projection.wave55.v1",
        "source_title": "CMBS",
        "runtime_ready": False,
        "source_capture_ref": "analysis/porting_wave55_native_cmbs.json#/static_equipment_key_windows",
        "source_appearance_rows": appearances,
        "source_descriptors": {"entries": entries, "prefix_lookup_rows": prefix_rows},
    }
    projection_file = output_dir.parent / (output_dir.name + "_projection.json")
    projection_file.parent.mkdir(parents=True, exist_ok=True)
    projection_file.write_text(json.dumps(projection, indent=1), encoding="utf-8")
    from materialize_cmbs_personnel_assets import materialize_personnel_assets
    catalog = materialize_personnel_assets(
        projection_file, manifest_path, output_dir,
        descriptor_ids=set(descriptor_ids),
        tag_context=Path(tag_context) if tag_context else None)
    return _descriptor_bindings_from_catalog(catalog, str(output_dir))


def build_personnel_appearance_private_rows(
    root: Path,
    *,
    result_ids: tuple[int, ...] | None = None,
    skin_catalog: dict[str, Any] | None = None,
    skin_catalog_ref: str | None = None,
    skin_output_dir: str | None = None,
    body_catalog: dict[str, Any] | None = None,
    body_catalog_ref: str | None = None,
    body_source_dir: str | None = None,
    body_alias_output: str | None = None,
    descriptor_asset_bindings: dict[str, Any] | None = None,
    materialize_descriptors_dir: str | None = None,
    descriptor_manifest: str | None = None,
    descriptor_tag_context: str | None = None,
    descriptor_reservations: dict[int, dict[str, Any]] | None = None,
    body_name_reservations: dict[str, int] | None = None,
    appearance_row_reservations: dict[int, int] | None = None,
    index_projection: dict[str, Any] | None = None,
    dependency_rows: dict[str, Any] | None = None,
    primary_bindings_path: Path | None = None,
    primary_bindings_ref: str | None = None,
    private_primary_rows_path: Path | None = None,
    identity_registry: Path | None = None,
    pack_id: str | None = None,
) -> dict[str, Any]:
    root = root.resolve()
    absent_evidence = appearance.appearance_absent_key_reader_evidence(root)
    source_capture = _load(root / appearance.SOURCE_CAPTURE)
    host_capture = _load(root / appearance.HOST_CAPTURE)
    if (source_capture.get("program") != "cmbs_unpacked.exe"
            or host_capture.get("program") != "CM Shock Force 2.exe"):
        raise ValueError("appearance capture program identities are unexpected")
    bases = _native_bases(host_capture)
    if index_projection is None:
        index_projection = appearance.build_personnel_appearance_index_projection(root)
    if dependency_rows is None:
        dependency_rows = appearance.build_personnel_appearance_dependency_rows(
            root, result_ids=result_ids, index_projection=index_projection)
    if dependency_rows.get("schema") != "aio.cmx2.personnel-appearance-dependency-rows.v1":
        raise ValueError("dependency rows have an unexpected schema")
    if result_ids is None:
        result_ids = tuple(sorted(row["source_appearance_result_id"]
                                  for row in dependency_rows["rows"]
                                  if row.get("source_appearance_result_id")))
    if (not result_ids or any(type(value) is not int for value in result_ids)
            or len(set(result_ids)) != len(result_ids)):
        raise ValueError("result_ids must be unique integers")
    deps = {row["source_appearance_result_id"]: row for row in dependency_rows["rows"]}
    missing = [value for value in result_ids if value not in deps]
    if missing:
        raise ValueError(f"dependency rows lack requested results: {missing}")
    batch_rows = {row.get("source_appearance_result_id"): row
                  for row in [*index_projection["target_appearance_index_batch_field_writes"].get("mapped_rows", []),
                              *index_projection["target_appearance_index_batch_field_writes"].get("unmapped_rows", [])]}
    selectors = _selector_contexts(root)
    option_rows = _option_descriptor_payloads(root)
    option_export = appearance._dependency_option_items(root, set(option_rows))
    if primary_bindings_path is not None:
        condition_crosswalk = appearance.build_primary_condition_crosswalk(
            root, bindings_path=Path(primary_bindings_path),
            bindings_ref=primary_bindings_ref,
            private_rows_path=(Path(private_primary_rows_path)
                               if private_primary_rows_path else None))
    else:
        condition_crosswalk = None
    condition_entries = ((condition_crosswalk or {}).get("entries") or {})

    descriptor_reservations = dict(descriptor_reservations or {})
    used_descriptor_indexes: set[int] = set()
    used_descriptor_keys: set[int] = set(bases["descriptor_keys"])
    reserved_payloads: dict[int, dict[str, Any]] = {}
    for source_id, reservation in descriptor_reservations.items():
        if type(source_id) is not int or not isinstance(reservation, dict):
            raise ValueError("descriptor reservations must map int source ids to objects")
        index = reservation.get("target_descriptor_index")
        key = reservation.get("target_persistent_key_u32")
        if type(index) is not int or type(key) is not int or not 1 <= key <= 0x7FFF:
            raise ValueError("descriptor reservation needs an index and positive signed-WORD key")
        if index in used_descriptor_indexes or key in used_descriptor_keys:
            raise ValueError("descriptor reservation collides with a native or reserved identity")
        used_descriptor_indexes.add(index)
        used_descriptor_keys.add(key)
        reserved_payloads[source_id] = {**reservation, "reserved": True}

    body_reservations = dict(body_name_reservations or {})
    body_name_reservations = body_reservations
    used_body_indices = set(range(bases["body_name_native_rows"]))
    for stem, index in body_reservations.items():
        if not isinstance(stem, str) or type(index) is not int or index in used_body_indices:
            raise ValueError("body-name reservation is invalid or collides")
        used_body_indices.add(index)
    appearance_reservations = dict(appearance_row_reservations or {})
    used_appearance_indexes = set(range(bases["appearance_rows"]))
    used_appearance_keys = set(bases["appearance_keys"])
    for source_id, index in appearance_reservations.items():
        if type(source_id) is not int or type(index) is not int:
            raise ValueError("appearance row reservations must map source ids to indexes")
        if index in used_appearance_indexes:
            raise ValueError("appearance row reservation collides with a native identity")
        used_appearance_indexes.add(index)

    # Pass 1: resolve every non-allocation field and classify each row.
    resolved_rows: dict[int, dict[str, Any]] = {}
    needed_descriptors: dict[int, set[int]] = {}
    for result_id in sorted(result_ids):
        dep = deps[result_id]
        issues: list[str] = []
        raw_row = batch_rows.get(result_id)
        if raw_row is None:
            issues.append("index_projection_row_absent")
            resolved_rows[result_id] = {"issues": issues}
            continue
        capture = raw_row.get("source_full_row_capture") or {}
        source_raw = bytes.fromhex(capture.get("raw_hex", ""))
        if (capture.get("capture_stage") != "static_image_not_runtime_normalized"
                or len(source_raw) != appearance.PREFIX_STRIDE
                or int(str(raw_row.get("source_full_row_address", "0")), 16)
                != appearance.SOURCE_PREFIX_BASE + result_id * appearance.PREFIX_STRIDE):
            issues.append("source_full_row_capture_geometry_invalid")
        variant = dep["index_projection"].get("target_host_variant_index")
        if type(variant) is not int or not 0 <= variant < 36:
            issues.append("variant_index_not_mapped")
        body = dep.get("body_identity") or {}
        source_stem = body.get("stem")
        if not isinstance(source_stem, str) or not source_stem:
            issues.append("body_stem_not_captured")
        if body.get("suffix_status") != "captured_empty_sentinel":
            issues.append("body_skin_suffix_not_empty")
        body_family = _body_alias_family(body_catalog, body_catalog_ref, source_stem or "")
        if body_family.get("status") != "CMBS_SOURCE_BODY_ALIAS_FAMILY_READY":
            issues.append("body_alias_family_unavailable:" + str(body_family.get("status")))
        bindings, skin_issues, _skin_pack_assets = _skin_bindings(
            skin_catalog, skin_catalog_ref, source_raw, result_id,
            skin_output_dir=skin_output_dir, absent_evidence=absent_evidence)
        issues.extend(skin_issues)
        # Slot classification.
        slot_bindings: list[dict[str, Any]] = []
        needed: set[int] = set()
        for slot in dep.get("option_slots") or []:
            slot_index = slot.get("slot_index")
            if type(slot_index) is not int or not 0 <= slot_index < SLOT_COUNT:
                raise ValueError(f"result {result_id} slot record has an invalid slot_index")
            block_offset = SLOT_OFFSET + slot_index * SLOT_STRIDE
            block = source_raw[block_offset:block_offset + SLOT_STRIDE]
            item_index = slot.get("item_index_u32")
            conditions = [value for value in slot.get("weapon_class_conditions_i32") or [] if value]
            prerequisites = [value for value in slot.get("prerequisite_model_ids_i32") or [] if value]
            raw_conditions = list(slot.get("weapon_class_conditions_i32") or [])
            condition_writes: list[dict[str, Any]] = []
            target_conditions: list[int] = []
            unresolved_conditions: list[int] = []
            if raw_conditions and raw_conditions[0] == 0 and any(raw_conditions[1:]):
                issues.append(f"slot_{slot_index}_condition_list_head_zero_with_tail")
            for position, source_value in enumerate(raw_conditions):
                if not source_value:
                    target_conditions.append(0)
                    continue
                entry = condition_entries.get(str(source_value))
                if entry is None:
                    unresolved_conditions.append(source_value)
                    target_conditions.append(0)
                    condition_writes.append({
                        "position": position,
                        "source_primary_ordinal": source_value,
                        "target_primary_ordinal": None,
                        "status": ("PRIMARY_CONDITION_CROSSWALK_NOT_SUPPLIED"
                                   if condition_crosswalk is None
                                   else "PRIMARY_CONDITION_ORDINAL_NOT_IN_BINDINGS"),
                    })
                    continue
                if not entry.get("installable"):
                    unresolved_conditions.append(source_value)
                    target_conditions.append(0)
                    condition_writes.append({
                        "position": position,
                        "source_primary_ordinal": source_value,
                        "source_display_name": entry.get("source_display_name"),
                        "target_primary_ordinal": None,
                        "status": "PRIMARY_CONDITION_TARGET_ROW_NOT_INSTALLABLE",
                        "resolution": entry.get("resolution"),
                        "blocked_reasons": list(entry.get("blocked_reasons") or []),
                    })
                    continue
                target_value = entry.get("condition_value")
                if type(target_value) is not int:
                    raise ValueError(
                        f"installable primary row {source_value} has no condition value")
                target_conditions.append(target_value)
                condition_writes.append({
                    "position": position,
                    "source_primary_ordinal": source_value,
                    "source_display_name": entry.get("source_display_name"),
                    "target_primary_ordinal": entry.get("target_primary_ordinal"),
                    "target_selector_input": target_value,
                    "target_persistent_key": entry.get("target_persistent_key"),
                    "resolution": entry.get("resolution"),
                    "status": "PRIMARY_CONDITION_MAPPED",
                })
            if unresolved_conditions:
                issues.append(
                    f"slot_{slot_index}_unmapped_primary_condition_ids:{unresolved_conditions}")
            if item_index == 0:
                issues.append(f"slot_{slot_index}_nonzero_block_with_zero_item")
                continue
            item = option_export.get(item_index)
            host_path = appearance._dependency_option_slot_host_path(host_capture, item) if item else {}
            target_descriptor = None
            identity_status = "PRIVATE_DESCRIPTOR_ROW_REQUIRED"
            if host_path.get("status") == "HOST_CONSUMER_FIELDS_BYTE_IDENTICAL":
                host_index = host_path.get("host_window_index")
                host_entries = [entry for entry in host_capture["host_static_equipment_key_windows"]["entries"]
                                if entry.get("index") == host_index]
                if len(host_entries) != 1:
                    issues.append(f"slot_{slot_index}_host_row_missing")
                else:
                    host_raw = bytes.fromhex(host_entries[0].get("raw_hex", ""))
                    expected = int(str(host_capture["host_static_equipment_key_windows"].get("base", "0")), 16) \
                        + host_index * 0x3C
                    if (len(host_raw) != 0x3C
                            or int(str(host_entries[0].get("address", "0")), 16) != expected
                            or host_raw[8:0x30].split(b"\0")[0].decode("ascii") != item.get("name")
                            or int.from_bytes(host_raw[0:4], "little") != item.get("persistent_key_u32")
                            or int.from_bytes(host_raw[4:8], "little") != item.get("override_index_u32")
                            or host_raw[0x30:0x37] != bytes.fromhex(item.get("gate_flags_raw_hex", ""))):
                        issues.append(f"slot_{slot_index}_host_row_identity_mismatch")
                    else:
                        target_descriptor = host_index
                        identity_status = "HOST_NATIVE_BYTE_IDENTICAL_DESCRIPTOR_ROW"
            if target_descriptor is None:
                needed.add(item_index)
            mapped_prereqs: list[int] = []
            for value in slot.get("prerequisite_model_ids_i32") or []:
                if value == 0:
                    mapped_prereqs.append(0)
                    continue
                source_id = abs(value)
                if source_id not in option_rows:
                    issues.append(f"slot_{slot_index}_prerequisite_descriptor_{value}_lacks_source_window")
                    mapped_prereqs.append(0)
                    continue
                prereq_item = option_export.get(source_id, {})
                prereq_host = appearance._dependency_option_slot_host_path(host_capture, prereq_item) if prereq_item else {}
                if prereq_host.get("status") == "HOST_CONSUMER_FIELDS_BYTE_IDENTICAL":
                    mapped_prereqs.append(prereq_host["host_window_index"] * (1 if value > 0 else -1))
                else:
                    needed.add(source_id)
                    mapped_prereqs.append(value)  # replaced after allocation; marker only
            slot_bindings.append({
                "slot_index": slot_index,
                "row_offset": f"0x{block_offset:03X}",
                "item_index_u32": item_index,
                "option_item": option_rows.get(item_index),
                "host_native_status": host_path.get("status"),
                "target_descriptor_index": target_descriptor,
                "descriptor_identity_status": identity_status,
                "weapon_class_conditions_i32": slot.get("weapon_class_conditions_i32"),
                "target_weapon_class_conditions_i32": target_conditions,
                "condition_writes": condition_writes,
                "prerequisite_model_ids_i32": slot.get("prerequisite_model_ids_i32"),
                "mapped_prerequisites": mapped_prereqs,
            })
        needed_descriptors[result_id] = needed
        resolved_rows[result_id] = {
            "source_raw": source_raw,
            "issues": issues,
            "bindings": bindings,
            "body_family": body_family,
            "source_stem": source_stem,
            "variant": variant,
            "slot_bindings": slot_bindings,
        }

    # Materialize option-descriptor assets only for rows that are otherwise
    # complete; blocked rows must not grow the descriptor inventory.
    candidate_results = [value for value in sorted(result_ids)
                         if not resolved_rows[value].get("issues")]
    if materialize_descriptors_dir:
        needed_for_assets = sorted({value for result_id in candidate_results
                                    for value in needed_descriptors.get(result_id, set())})
        if needed_for_assets:
            descriptor_asset_bindings = _materialize_option_descriptors(
                root, option_rows, set(needed_for_assets),
                Path(materialize_descriptors_dir),
                Path(descriptor_manifest or (root / "db/derived/resource_manifests/cmbs_to_cmsf2.json")),
                descriptor_tag_context)

    # Pass 2: allocate private descriptor rows for every needed source descriptor
    # referenced by an otherwise-complete row.
    all_needed = sorted({value for result_id in candidate_results
                         for value in needed_descriptors.get(result_id, set())})
    next_index = bases["descriptor_rows"]
    next_key = 1
    descriptor_rows: dict[int, dict[str, Any]] = {}
    for source_id in all_needed:
        source = option_rows[source_id]
        reservation = reserved_payloads.get(source_id)
        if reservation is not None:
            target_index = reservation["target_descriptor_index"]
            target_key = reservation["target_persistent_key_u32"]
        else:
            while next_index in used_descriptor_indexes:
                next_index += 1
            target_index = next_index
            used_descriptor_indexes.add(target_index)
            next_index += 1
            preferred = source["persistent_key_u32"]
            target_key = preferred if 1 <= preferred <= 0x7FFF and preferred not in used_descriptor_keys else None
            if target_key is None:
                while next_key in used_descriptor_keys:
                    next_key += 1
                if next_key > 0x7FFF:
                    raise ValueError("no free positive signed-WORD descriptor key remains")
                target_key = next_key
        used_descriptor_keys.add(target_key)
        alias = f"{TARGET_DESCRIPTOR_PREFIX}{source_id:04d}"
        encoded = alias.encode("ascii")
        if len(encoded) >= DESCRIPTOR_NAME_BYTES:
            raise ValueError(f"descriptor alias for source {source_id} does not fit 0x28 bytes")
        payload = bytearray(bytes.fromhex(source["source_payload_hex"]))
        payload[0:2] = target_key.to_bytes(2, "little")
        payload[2:4] = b"\0\0"
        payload[DESCRIPTOR_NAME_OFFSET:DESCRIPTOR_NAME_END] = (
            encoded + b"\0" * (DESCRIPTOR_NAME_BYTES - len(encoded)))
        asset = _descriptor_asset(descriptor_asset_bindings, source_id)
        asset_status = "PENDING_MATERIALIZATION"
        if asset is not None:
            asset_status = asset.get("status") or "UNKNOWN"
        descriptor_rows[source_id] = {
            "source_descriptor_index": source_id,
            "source_persistent_key_u32": source["persistent_key_u32"],
            "source_prefix_index_u32": source["prefix_index_u32"],
            "source_resource_name": source["resource_name"],
            "source_gate_flags_hex": source["gate_flags_hex"],
            "target_descriptor_index": target_index,
            "target_persistent_key_u32": target_key,
            "target_resource_stem": alias,
            "target_resource_filename": alias + ".mdr",
            "target_prefix_index_u32": source["prefix_index_u32"],
            "payload_size_bytes": DESCRIPTOR_PAYLOAD_BYTES,
            "payload_hex": payload.hex(),
            "preserved_fields": ["prefix_index", "gate_flags", "payload_byte_0x37"],
            "changed_fields": ["persistent_key wire form", "resource name"],
            "asset_binding": asset,
            "asset_status": asset_status,
            "source_refs": {"control": source["source_control_ref"], "item": source["source_item_ref"]},
        }

    # Bind the allocated private descriptor indexes into every slot record.
    for resolved in resolved_rows.values():
        for binding in resolved.get("slot_bindings") or []:
            if binding.get("target_descriptor_index") is None:
                private = descriptor_rows.get(binding.get("item_index_u32"))
                if private is not None:
                    binding["target_descriptor_index"] = private["target_descriptor_index"]
                    binding["descriptor_identity_status"] = "PRIVATE_DESCRIPTOR_ROW_ALLOCATED"

    # Pass 3: every requested source result gets a stable private identity even
    # when its payload is blocked. Physical row index and key are distinct: the
    # native host rows already use independent key values (e.g. row44/key58).
    # The ordinal is the source result id, not the request position, so a row keeps
    # the same private index/key whether the caller requests the full capture sample
    # or one root's subset; index = native_rows + (result_id - 1) and
    # key = 0x140 + (result_id - 1) for the whole 1..19 domain.
    requested_sorted = sorted(result_ids)
    physical_index: dict[int, int] = {}
    result_dword_by_id: dict[int, int] = {}
    for result_id in requested_sorted:
        ordinal = result_id - 1
        default_index = bases["appearance_rows"] + ordinal
        reserved_index = appearance_reservations.get(result_id)
        if reserved_index is None:
            reserved_index = default_index
            if reserved_index in used_appearance_indexes:
                raise ValueError(
                    f"private appearance row {reserved_index} for result {result_id} collides "
                    "with a native or reserved identity")
            used_appearance_indexes.add(reserved_index)
        physical_index[result_id] = reserved_index
        result_dword_by_id[result_id] = PRIVATE_PROFILE_RESULT_BASE + (
            reserved_index - bases["appearance_rows"]
        )

    private_key: dict[int, int] = {}
    if identity_registry is not None:
        from pack_wire_identity import WireIdentityLedger  # noqa: E402
        ledger = WireIdentityLedger.load(identity_registry)
        allocated = ledger.allocate(
            "appearance",
            pack_id or "aio_cmbs_runtime",
            [str(rid) for rid in requested_sorted],
            host_exe=root.parent / "CM Shock Force 2.exe",
            native_tokens=used_appearance_keys,
            commit=True,
            retire_missing=False,
        )
        ledger.save(identity_registry)
        for result_id in requested_sorted:
            key = int(allocated[str(result_id)])
            used_appearance_keys.add(key)
            private_key[result_id] = key
    else:
        cursor = 0x4000
        for result_id in requested_sorted:
            while cursor in used_appearance_keys or cursor == 0x8000:
                cursor += 1
            if cursor >= 0x8000:
                raise ValueError("appearance permanent persistent key domain exhausted")
            used_appearance_keys.add(cursor)
            private_key[result_id] = cursor
            cursor += 1
    next_body = bases["body_name_native_rows"]
    body_rows: dict[str, dict[str, Any]] = {}
    emitted: list[dict[str, Any]] = []
    identity_map: list[dict[str, Any]] = []
    for result_id in sorted(result_ids):
        resolved = resolved_rows[result_id]
        dep = deps[result_id]
        row_index = physical_index[result_id]
        target_key = private_key[result_id]
        target_result_dword = result_dword_by_id[result_id]
        blocking = list(resolved.get("issues") or [])
        if row_index is not None:
            for source_id in needed_descriptors.get(result_id, set()):
                if source_id not in descriptor_rows:
                    continue  # blocked row: its descriptors are intentionally not allocated
                asset = descriptor_rows[source_id]["asset_binding"]
                if not asset or asset.get("status") != "SOURCE_ASSET_MATERIALIZED_RUNTIME_UNVERIFIED":
                    blocking.append(f"descriptor_{source_id}_asset_not_materialized")
        payload_hex = None
        body_binding = None
        if not blocking and row_index is not None:
            stem = resolved["source_stem"]
            target_stem = TARGET_STEM_PREFIX + stem
            if target_stem not in body_rows:
                body_index = body_name_reservations.get(stem)
                if body_index is None:
                    while next_body in used_body_indices:
                        next_body += 1
                    body_index = next_body
                    used_body_indices.add(body_index)
                    next_body += 1
                target_payload = (target_stem.encode("ascii")
                                  + b"\0" * (BODY_NAME_STEM_BYTES - len(target_stem.encode("ascii")))
                                  + b"\0" * BODY_NAME_SUFFIX_BYTES)
                body_rows[target_stem] = {
                    "target_name_index": body_index,
                    "target_stem": target_stem,
                    "source_stem": stem,
                    "payload_size_bytes": BODY_NAME_PAYLOAD_BYTES,
                    "payload_hex": target_payload.hex(),
                    "aliases": _stage_body_aliases(resolved["body_family"],
                                                   body_source_dir, body_alias_output),
                    "body_catalog_ref": body_catalog_ref,
                    "suffix_status": "captured_empty_sentinel",
                }
            body_binding = body_rows[target_stem]
            prefix = bytearray(appearance.PREFIX_BYTES)
            prefix[0:4] = row_index.to_bytes(4, "little")
            prefix[4:8] = target_key.to_bytes(4, "little")
            prefix[8:12] = body_binding["target_name_index"].to_bytes(4, "little")
            string_writes = []
            for role, offset in STRING_ROLE_OFFSETS.items():
                source_field = resolved["source_raw"][offset:offset + appearance.STRING_BYTES]
                binding = resolved["bindings"].get(offset) or {
                    "role": role, "target_value": None, "status": "NOT_RESOLVED"}
                target_value = binding.get("target_value")
                if target_value is None:
                    blocking.append(f"string_{role}_not_resolved")
                    continue
                target_field = _string_target(source_field, target_value)
                prefix[offset:offset + appearance.STRING_BYTES] = target_field
                string_writes.append({
                    "field_offset": f"0x{offset:03X}",
                    "role": role,
                    "source_value": appearance._cstring(
                        resolved["source_raw"], offset, appearance.STRING_BYTES, role),
                    "target_value": target_value,
                    "target_raw_bytes_hex": target_field.hex(),
                    "binding_status": binding.get("status"),
                    "asset_binding": binding,
                })
            if blocking:
                payload_hex = None
            else:
                payload = bytearray(appearance.PREFIX_STRIDE)
                payload[:appearance.PREFIX_BYTES] = prefix
                payload[VARIANT_OFFSET:VARIANT_OFFSET + 4] = resolved["variant"].to_bytes(4, "little")
                # Copy every source slot block first; only proven fields change.
                for slot_index in range(SLOT_COUNT):
                    offset = SLOT_OFFSET + slot_index * SLOT_STRIDE
                    payload[offset:offset + SLOT_STRIDE] = (
                        resolved["source_raw"][offset:offset + SLOT_STRIDE])
                for binding in resolved["slot_bindings"]:
                    slot_index = binding["slot_index"]
                    offset = SLOT_OFFSET + slot_index * SLOT_STRIDE
                    target_descriptor = binding["target_descriptor_index"]
                    if target_descriptor is None:
                        descriptor = descriptor_rows[binding["item_index_u32"]]
                        target_descriptor = descriptor["target_descriptor_index"]
                    payload[offset:offset + 4] = target_descriptor.to_bytes(4, "little")
                    target_conditions = binding.get("target_weapon_class_conditions_i32") or []
                    if len(target_conditions) != appearance.PRIMARY_CONDITION_COUNT:
                        raise AssertionError(
                            "slot condition projection is not 20 dwords")
                    for position, target_value in enumerate(target_conditions):
                        payload[offset + 0x08 + 4 * position:
                                offset + 0x0C + 4 * position] = int(target_value).to_bytes(
                                    4, "little", signed=True)
                    for position, value in enumerate(binding["prerequisite_model_ids_i32"]):
                        target_value = 0
                        if value:
                            source_id = abs(value)
                            if source_id in descriptor_rows:
                                # A pass-2 allocation is an unsigned physical row index,
                                # so the source sign is applied here, exactly once.
                                target_value = (
                                    descriptor_rows[source_id]["target_descriptor_index"] *
                                    (1 if value > 0 else -1))
                            else:
                                # Pass 1 already resolved the host-native reuse row and
                                # applied the source sign; multiplying again inverts a
                                # required-absent value into required-present.
                                target_value = binding["mapped_prerequisites"][position]
                            # The value written to the wire is the resolved value: keep
                            # the binding metadata identical instead of leaving pass 1's
                            # placeholder behind.
                            binding["mapped_prerequisites"][position] = target_value
                        payload[offset + 0x58 + 4 * position:
                                offset + 0x5C + 4 * position] = int(target_value).to_bytes(
                                    4, "little", signed=True)
                if len(payload) != appearance.PREFIX_STRIDE:
                    raise AssertionError("private appearance payload is not 0xFF0 bytes")
                payload_hex = payload.hex()
                emitted.append({
                    "source_appearance_result_id": result_id,
                    "target_appearance_physical_row_index": row_index,
                    "target_appearance_key_u32": target_key,
                    "target_appearance_variant_index": resolved["variant"],
                    "target_profile_result_dword": target_result_dword,
                    "target_appearance_row_index": row_index,
                    "target_persistent_key_u32": target_key,
                    "payload_size_bytes": appearance.PREFIX_STRIDE,
                    "payload_hex": payload_hex,
                    "source_row_address": dep.get("source_row_address"),
                    "source_row_capture_ref": dep.get("source_row_capture_ref"),
                    "body_name_binding": body_binding,
                    "variant_binding": {
                        "field_offset": "0x14C",
                        "source_variant_index": dep["identity_fields"]["variant_index_u32"],
                        "target_host_variant_index": resolved["variant"],
                        "status": dep["index_projection"].get("status"),
                    },
                    "string_writes": string_writes,
                    "slot_bindings": list(resolved["slot_bindings"]),
                    "source_slot_bindings": resolved["slot_bindings"],
                    "slot_condition_projection": [
                        {
                            "slot_index": binding["slot_index"],
                            "row_offset": binding["row_offset"],
                            "source_conditions_i32": binding["weapon_class_conditions_i32"],
                            "target_conditions_i32": binding["target_weapon_class_conditions_i32"],
                            "writes": binding["condition_writes"],
                        }
                        for binding in resolved["slot_bindings"]
                        if binding["condition_writes"]],
                    "row_status": "COMPLETE_PRIVATE_APPEARANCE_ROW",
                })
        variant_value = resolved.get("variant")
        if type(variant_value) is not int:
            variant_value = None
        identity_map.append({
            "source_appearance_result_id": result_id,
            "status": "COMPLETE_PRIVATE_ROW" if payload_hex else "BLOCKED_UNRESOLVED_FIELDS",
            "row_status": ("COMPLETE_PRIVATE_APPEARANCE_ROW" if payload_hex
                           else "BLOCKED_UNRESOLVED_FIELDS"),
            "payload_status": "EMITTED" if payload_hex else "BLOCKED",
            "target_appearance_physical_row_index": row_index,
            "target_appearance_key_u32": target_key,
            "target_appearance_variant_index": variant_value,
            "target_profile_result_dword": target_result_dword,
            "target_appearance_row_index": row_index,
            "target_persistent_key_u32": target_key,
            "target_appearance_row_ref": (f"#/rows/{len(emitted) - 1}" if payload_hex else None),
            "direct_profile_result_dword_without_translation": None,
            "native_key_scan_required": True,
            "profile_selector_contexts": selectors.get(result_id, []),
            "blocking_fields": blocking,
            # The identity entry is the source-side record of the requested
            # result, so it carries the source slot bindings whether the row
            # was emitted or blocked.  A consumer that re-derives this root's
            # source primary conditions (the primary scope pass) reads them
            # here; emitting them only for blocked rows would silently drop
            # every condition of a completed row and its model-view demand.
            "source_slot_bindings": resolved.get("slot_bindings", []),
            "source_field_issues": resolved.get("issues", []),
        })

    private_scan_rows = max(physical_index.values()) + 1
    clamp_site = {
        "address": "0x006A011F",
        "instruction": "CMP ECX,0x3B",
        "role": "saved-key row-index clamp; indexes >= 0x3B are replaced with 1",
        "required_target_value_hex": f"0x{private_scan_rows:X}",
    }
    end_site = {
        "address": "0x006A010C",
        "instruction": "CMP EAX,0xB68094",
        "target_address": "0x00B68094",
        "role": "appearance key-reader end sentinel (prefix base + native_rows*0xFF0 + 4)",
    }
    # The host slot loop (FUN_006A3050: ``CMP ECX,0x24`` / ``JL`` at
    # 006a343f/006a3442, plus the ``*local_38 == 0`` terminator at 006a30a7)
    # reads all 0x24 blocks of the row, and this producer ships every one of
    # them in slot_bindings. Every private descriptor reference written into any
    # slot block -- its own item index and every signed prerequisite -- must
    # therefore be declared here, or the pack would carry an index that is never
    # registered and the union table would silently name a different row.
    emitted_descriptor_indexes: set[int] = set()
    for row in emitted:
        for binding in row.get("source_slot_bindings") or []:
            target = binding.get("target_descriptor_index")
            if type(target) is int:
                emitted_descriptor_indexes.add(target)
            for value in binding.get("prerequisite_model_ids_i32") or []:
                if not value:
                    continue
                private = descriptor_rows.get(abs(value))
                if private is not None:
                    emitted_descriptor_indexes.add(private["target_descriptor_index"])
    private_descriptor_rows = [descriptor_rows[key] for key in sorted(descriptor_rows)
                               if descriptor_rows[key]["target_descriptor_index"]
                               in emitted_descriptor_indexes]
    private_body_rows = sorted(body_rows.values(), key=lambda row: row["target_name_index"])
    descriptor_scan_rows = (max((row["target_descriptor_index"] for row in private_descriptor_rows),
                                default=bases["descriptor_rows"] - 1) + 1)
    pack_asset_index = appearance.enumerate_personnel_appearance_pack_assets({
        "rows": emitted,
        "private_descriptor_rows": private_descriptor_rows,
    })
    pack_asset_counts: dict[str, int] = {}
    pack_asset_coverage: dict[str, int] = {}
    for asset in pack_asset_index:
        pack_asset_counts[asset["kind"]] = pack_asset_counts.get(asset["kind"], 0) + 1
        pack_asset_coverage[asset["kind"]] = pack_asset_coverage.get(asset["kind"], 0) + 1
        for secondary in asset.get("also_required_as") or []:
            pack_asset_coverage[secondary] = pack_asset_coverage.get(secondary, 0) + 1
    private_identities = []
    for result_id in requested_sorted:
        entry = next(item for item in identity_map
                     if item["source_appearance_result_id"] == result_id)
        private_identities.append({
            "source_appearance_result_id": result_id,
            "target_appearance_physical_row_index": entry["target_appearance_physical_row_index"],
            "target_appearance_key_u32": entry["target_appearance_key_u32"],
            "target_appearance_variant_index": entry["target_appearance_variant_index"],
            "target_profile_result_dword": entry["target_profile_result_dword"],
            "installable": entry["payload_status"] == "EMITTED",
            "blocking_fields": entry["blocking_fields"],
        })
    unresolved_source_assets = []
    aio_absent_key_index: list[dict[str, Any]] = []
    pack_basenames = {asset["target_pack_path"].rsplit("/", 1)[-1].casefold()
                      for asset in pack_asset_index}
    for row in emitted:
        for write in row.get("string_writes") or []:
            binding = write.get("asset_binding") or {}
            if binding.get("source_asset_missing"):
                target_key = binding.get("target_lookup_key")
                if (not isinstance(target_key, str)
                        or not target_key.startswith(appearance.ABSENT_KEY_PREFIX)
                        or target_key == binding.get("source_value")):
                    raise ValueError(
                        "a source-absent key escaped the AIO namespace: "
                        f"{target_key!r} for {binding.get('source_value')!r}")
                probes = [target_key + ".bmp", target_key + " 1.bmp"]
                collisions = [name for name in pack_basenames
                              if name.startswith(target_key.casefold())]
                if collisions:
                    raise ValueError(
                        "namespaced absent key collides with a pack asset: " + repr(collisions))
                bare_probes = [str(binding.get("source_value")) + ".bmp"]
                bare_collisions = [name for name in bare_probes
                                   if name.casefold() in pack_basenames]
                if bare_collisions:
                    raise ValueError(
                        "the AIO pack materializes the bare source-missing name: "
                        + repr(bare_collisions))
                entry = {
                    "source_appearance_result_id": row["source_appearance_result_id"],
                    "field_offset": write["field_offset"],
                    "role": write["role"],
                    "source_value": binding.get("source_value"),
                    "target_lookup_key": target_key,
                    "status": binding.get("status"),
                    "explicit_absence_state": binding.get("explicit_absence_state"),
                    "missing_candidates": binding.get("missing_candidates"),
                    "engine_fallback": (
                        "2x2 0xFF000000 image from the native reader's NULL branch; the image "
                        "object keeps open-success byte +0x18 == 0"),
                    "pack_file_present": False,
                    "probed_pack_names": probes,
                    "native_absent_reader_ref": "#/appearance_absent_key_reader_evidence",
                }
                aio_absent_key_index.append(entry)
                unresolved_source_assets.append({
                    "source_appearance_result_id": row["source_appearance_result_id"],
                    "field_offset": write["field_offset"],
                    "role": write["role"],
                    "source_value": binding.get("source_value"),
                    "target_lookup_key": target_key,
                    "status": binding.get("status"),
                    "explicit_absence_state": binding.get("explicit_absence_state"),
                    "missing_candidates": binding.get("missing_candidates"),
                    "pack_file_present": False,
                    "native_absent_reader_ref": "#/appearance_absent_key_reader_evidence",
                })
    native_sites = {
        "appearance": {
            "key_scan_base": {"address": "0x006A00FD", "instruction": "MOV EAX,0xB2D444"},
            "key_scan_end": {"address": "0x006A010C", "instruction": "CMP EAX,0xB68094",
                             "required_value": f"0x{bases['appearance_prefix_base'] + private_scan_rows * bases['appearance_prefix_stride'] + 4:08X}"},
            "key_scan_loop": {"address": "0x006A0102", "instruction": "CMP EDX,dword ptr [EAX]"},
            "index_clamp": {"address": "0x006A011F", "instruction": "CMP ECX,0x3B",
                            "cmov": "0x006A0127 CMOVGE ECX,EAX (EAX=1)",
                            "required_value": f"0x{bases['appearance_rows'] + len(requested_sorted):X}"},
            "index_store": {"address": "0x006A012A", "instruction": "MOV dword ptr [ESI+0x348],ECX"},
            "row_base_add": ["0x0069E7E8", "0x006A097A", "0x006A128D"],
            "key_serializer": {"address": "0x006A1B34", "instruction": "MOVZX EAX,word ptr [EAX+0xB2D444]"},
        },
        "body_name": {
            "payload_base_lea": ["0x0069DCA6", "0x0069DD30", "0x0069DDBF"],
            "suffix_base": ["0x006A0FC6", "0x006A0FCD"],
            "consumer_base": "0x00B686C4",
        },
        "static_descriptor": {
            "key_scan_base": {"address": "0x006A093B", "instruction": "MOV EAX,0xB69E04"},
            "key_scan_end": {"address": "0x006A0948", "instruction": "CMP EAX,0xB6BE20"},
            "row_index_store": {"address": "0x006A0957", "instruction": "MOV dword ptr [ESI+0x4],ECX"},
            "key_serializer": {"address": "0x006A2401", "instruction": "MOVZX EAX,word ptr [ECX*4+0xB69E04]"},
        },
        "profile_selector": {
            "modern_path": "FUN_0069F860 reads the signed16 selector before 0x006A00FD and stores it at [ESI+0x348]; the 0x006A00FD..0x006A012A key scan resolves it to a row index.",
            "legacy_path": "FUN_0069D470 is only called when the game version at DAT_00e58b18+0xA84 is <0x3A; its 0x3B compare is not on the modern CMSF2 path. Do not hook it for 0x140+ selectors.",
        },
    }

    return {
        "schema": SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_host_appearance_rows_emitted": len(emitted),
        "requested_result_ids": list(result_ids),
        "native_tables": {
            "appearance": {
                "base": f"0x{bases['appearance_prefix_base']:08X}",
                "stride_bytes": bases["appearance_prefix_stride"],
                "native_reader_rows": bases["appearance_rows"],
                "native_keys_u32": bases["appearance_keys"],
                "physical_rows_end_exclusive": f"0x{bases['appearance_prefix_base'] + bases['appearance_rows'] * bases['appearance_prefix_stride']:08X}",
                "key_column_offset": 4,
            },
            "body_name": {
                "base": f"0x{BODY_NAME_BASE:08X}",
                "stride_bytes": BODY_NAME_STRIDE,
                "native_rows": bases["body_name_native_rows"],
                "payload_bytes": BODY_NAME_PAYLOAD_BYTES,
            },
            "static_descriptor": {
                "base": "0x00B69E04",
                "stride_bytes": 0x3C,
                "native_reader_rows": bases["descriptor_rows"],
            },
        },
        "allocation": {
            "appearance_index_base": bases["appearance_rows"],
            "body_name_index_base": bases["body_name_native_rows"],
            "descriptor_index_base": bases["descriptor_rows"],
            "profile_result_code_base": f"0x{PRIVATE_PROFILE_RESULT_BASE:X}",
            "appearance_row_reservations": {str(k): v for k, v in appearance_reservations.items()},
            "body_name_reservations": body_name_reservations or {},
            "descriptor_reservations": {str(k): v for k, v in descriptor_reservations.items()},
        },
        "rows": emitted,
        "pack_asset_index": pack_asset_index,
        "pack_asset_counts_by_kind": dict(sorted(pack_asset_counts.items())),
        "pack_asset_coverage_by_kind": dict(sorted(pack_asset_coverage.items())),
        "pack_asset_total_bytes": sum(asset["size_bytes"] for asset in pack_asset_index),
        "pack_asset_contract": {
            "schema": "aio.cmx2.personnel-appearance-pack-assets.v1",
            "consumer_key": "pack_asset_index",
            "entry_fields": ["kind", "also_required_as", "label", "target_pack_path",
                             "source_materialized_path", "size_bytes", "sha256", "status"],
            "copy_rule": ("the pack stage copies each entry from source_materialized_path to "
                          "target_pack_path after verifying size_bytes and sha256; the producer "
                          "never claims a copy it did not make"),
            "counts_semantics": (
                "pack_asset_counts_by_kind counts each entry once under its primary kind; "
                "pack_asset_coverage_by_kind also counts also_required_as, so a bitmap shared "
                "by a skin alias and a descriptor texture is one file but two coverage roles"),
            "body_alias_registration": ("body_alias_mds entries are staged files only; the "
                                        "body-name table row is registered by the middleware, "
                                        "not by a file copy"),
            "absent_key_rule": (
                "a source-absent bitmap key is emitted with the '"
                + appearance.ABSENT_KEY_PREFIX + "' prefix and is NOT a pack asset: it is "
                "enumerated in aio_absent_key_index, never in pack_asset_index, and the native "
                "open-miss path builds the engine's own 2x2 fallback image"),
            "absent_key_isolation": (
                "the pack stage must not create a file for any aio_absent_key_index entry; the "
                "producer rejects a namespaced absent key that collides with a pack basename"),
        },
        "primary_condition_crosswalk": condition_crosswalk,
        "primary_condition_gap": {
            "blocked_source_primary_ordinals": sorted({
                write["source_primary_ordinal"]
                for row in identity_map
                for slot in (row.get("source_slot_bindings") or [])
                for write in (slot.get("condition_writes") or [])
                if write["status"] != "PRIMARY_CONDITION_MAPPED"}),
            "requirements": [
                {
                    "source_primary_ordinal": value,
                    "source_display_name": (condition_entries.get(str(value)) or {}).get(
                        "source_display_name"),
                    "resolution": (condition_entries.get(str(value)) or {}).get("resolution"),
                    "blocked_reasons": list(
                        (condition_entries.get(str(value)) or {}).get("blocked_reasons") or []),
                }
                for value in sorted({
                    write["source_primary_ordinal"]
                    for row in identity_map
                    for slot in (row.get("source_slot_bindings") or [])
                    for write in (slot.get("condition_writes") or [])
                    if write["status"] != "PRIMARY_CONDITION_MAPPED"})
            ],
            "unblocks": ("every appearance row above is otherwise complete; once the primary "
                         "owner resolves each ordinal to host_native_row or a private row with a "
                         "proven selector input, re-running this producer emits those rows "
                         "without any other change"),
        },
        "unresolved_source_assets": unresolved_source_assets,
        "appearance_absent_key_reader_evidence": absent_evidence,
        "aio_absent_key_index": aio_absent_key_index,
        "appearance_result_identity_map": identity_map,
        "private_body_name_rows": private_body_rows,
        "private_descriptor_rows": private_descriptor_rows,
        "private_appearance_identities": private_identities,
        "native_sites": native_sites,
        "native_rebase_requirements": {
            "appearance_table_rebase": {
                "copy_native_rows": bases["appearance_rows"],
                "reserved_private_rows": private_scan_rows - bases["appearance_rows"],
                "reserved_private_row_indexes": sorted(physical_index.values()),
                "emitted_private_rows": len(emitted),
                "scan_rows_total": private_scan_rows,
                "private_row_payload_bytes": bases["appearance_prefix_stride"],
                "key_column_offset": 4,
                "gap_key_u32": "0xFFFFFFFF",
                "reader_end_sentinel": end_site,
                "saved_key_index_clamp": clamp_site,
                "operand_inventory_ref": "analysis/porting_wave55_native_cmsf2.json#/appearance_native_0xff0_operand_inventory/references",
                "operand_site_count": host_capture["appearance_native_0xff0_operand_inventory"]["references"]["reference_count_captured"],
                "operand_sites_capped": host_capture["appearance_native_0xff0_operand_inventory"]["references"]["references_capped"],
            },
            "profile_result_routing": {
                "selector_source": "FUN_0069F860 reads the signed16 selector and runs the 0x006A00FD..0x006A012A key scan; the resolved row index is stored at [ESI+0x348].",
                "private_result_codes": {
                    "base": f"0x{PRIVATE_PROFILE_RESULT_BASE:X}",
                    "count": len(requested_sorted),
                    "mapping": {f"0x{row['target_profile_result_dword']:X}": row["target_appearance_physical_row_index"]
                                for row in private_identities},
                    "installable": {f"0x{row['target_profile_result_dword']:X}": row["installable"]
                                    for row in private_identities},
                },
                "required_translation": (
                    "The converted profile selector is the private code 0x140+ordinal. Extend the "
                    "0x006A010C scan end past the appended rows and raise the 0x006A011F clamp "
                    "immediate to 0x3B+reserved_rows; the native scan then resolves the code to the "
                    "private physical row index. A 0x69D470 hook is wrong for the modern path."),
            },
            "body_name_directory": {
                "append_rows": len(body_rows),
                "payload_bytes": BODY_NAME_PAYLOAD_BYTES,
                "native_rows": bases["body_name_native_rows"],
                "required_loader_rows": sorted(row["target_name_index"] for row in body_rows.values()),
            },
            "static_descriptor_directory": {
                "append_rows": descriptor_scan_rows - bases["descriptor_rows"],
                "scan_rows_total": descriptor_scan_rows,
                "key_base_site": {"address": "0x006A093B", "instruction": "MOV EAX,0xB69E04"},
                "scan_end_site": {
                    "address": "0x006A0948", "instruction": "CMP EAX,0xB6BE20",
                    "required_value": f"0x{0x00B69E04 + descriptor_scan_rows * 0x3C:08X}"},
                "payload_bytes": DESCRIPTOR_PAYLOAD_BYTES,
                "native_rows": bases["descriptor_rows"],
                "required_loader_rows": sorted(row["target_descriptor_index"] for row in private_descriptor_rows),
                "consumer_slot_scan": (
                    "FUN_006A3050 walks the row's slot blocks by +0x68 from slot 0 until the "
                    "first zero item index and returns after slot 0x23 (006a343f CMP ECX,0x24); "
                    "every declared row here is referenced by a slot item or prerequisite inside "
                    "that scan, and slot_bindings now declares all 0x24 blocks"),
            },
            "site_inventory_requirement": (
                "Generate the appearance operand-site table from the captured inventory (no heuristic "
                "scan); the 37 captured references include register-relative reads whose base literals "
                "are among the same inventory. Keep the reported uncapped/zero-unparsed status."),
        },
        "prefix_table_evidence": {
            "source_base": f"0x{PREFIX_TABLE_SOURCE:08X}",
            "host_base": f"0x{PREFIX_TABLE_HOST:08X}",
            "stride_bytes": PREFIX_TABLE_STRIDE,
            "observed_rows": 12,
            "observation": "Ghidra read-only memory reads of both programs at the two captured bases are byte-identical over the 12 observed 0x20-byte rows; prefix index 1 is 'chinstrap', 2 is 'headgear'. Rows beyond the observed set are not claimed.",
        },
        "summary": {
            "requested_rows": len(result_ids),
            "complete_private_rows": len(emitted),
            "blocked_rows": len(result_ids) - len(emitted),
            "private_body_name_rows": len(private_body_rows),
            "private_descriptor_rows": len(private_descriptor_rows),
            "rows_with_mapped_primary_conditions": sum(
                1 for row in emitted if row.get("slot_condition_projection")),
            "mapped_primary_condition_writes": sum(
                len([write for slot in row.get("slot_condition_projection") or []
                     for write in slot["writes"] if write["status"] == "PRIMARY_CONDITION_MAPPED"])
                for row in emitted),
            "blocked_on_primary_condition_ids": sum(
                1 for row in identity_map
                if any("primary_condition" in item for item in row["blocking_fields"])),
            "blocked_on_incomplete_private_primary_rows": sorted({
                write["source_primary_ordinal"]
                for row in identity_map
                for slot in (row.get("source_slot_bindings") or [])
                for write in (slot.get("condition_writes") or [])
                if write["status"] == "PRIMARY_CONDITION_TARGET_ROW_NOT_INSTALLABLE"
                and write.get("resolution") == "blocked_incomplete_private_row"}),
            "blocked_on_other_primary_conditions": sorted({
                write["source_primary_ordinal"]
                for row in identity_map
                for slot in (row.get("source_slot_bindings") or [])
                for write in (slot.get("condition_writes") or [])
                if write["status"] != "PRIMARY_CONDITION_MAPPED"
                and write.get("resolution") != "blocked_incomplete_private_row"}),
            "pack_asset_files": len(pack_asset_index),
            "pack_asset_total_bytes": sum(asset["size_bytes"] for asset in pack_asset_index),
            "aio_namespaced_absent_keys": len(aio_absent_key_index),
        },
        "limits": [
            "A slider condition dword is a primary-table row ordinal; it is rewritten only through the primary owner's host_native_row/private_row_complete resolutions. An unresolved ordinal keeps the row blocked instead of being zeroed: an empty condition list means unconditional and a never-satisfiable slot cannot be expressed by zeroing dwords.",
            "The condition domain is the soldier's own tagged primary-kind0 object (+0xEC gate then +0x2C compare). Smallarm kind1 objects return 1 from +0xEC and are skipped, and no vehicle weapon mount is read.",
            "Private descriptor rows preserve the source prefix index, gate bytes and payload byte +0x37; only the wire key and resource name change.",
            "Skin fields reference materialized CMBS-source bitmap aliases; a source-absent key is emitted under the AIO namespace, never as a bare token, and is never replaced by a host bitmap. The native open-miss path builds the engine's 2x2 fallback image and leaves the image open-success byte clear.",
            "Body MDS aliases are exact CMBS source bytes under namespaced filenames; rendering/skeleton compatibility is not claimed.",
            "pack_asset_index is the single pack-asset enumeration: every entry is verified on disk by size and sha256 and is staged, not copied. The pack stage performs the copy; body-name table registration is a middleware action.",
            "The private row is a data payload plus a rebase contract. No row is registered in the running host by this tool, and no runtime result is claimed.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--skin-catalog", type=Path,
                        help="in-memory-equivalent skin catalog JSON (required for complete rows)")
    parser.add_argument("--skin-catalog-ref")
    parser.add_argument("--skin-output-dir", help="directory containing the catalog's textures/ tree")
    parser.add_argument("--body-source-dir", default=str(ROOT / ".tmp/personnel-body-wave58"))
    parser.add_argument("--body-alias-output", default=None,
                        help="stage namespaced MDS aliases under this directory")
    parser.add_argument("--materialize-descriptors", default=None,
                        help="new directory under aio/.tmp for option descriptor assets")
    parser.add_argument("--descriptor-manifest", default=None)
    parser.add_argument("--descriptor-tag-context", default=None)
    parser.add_argument("--descriptor-catalog", type=Path,
                        help="personnel_assets.json from materialize_cmbs_personnel_assets.py")
    parser.add_argument("--body-catalog", type=Path,
                        default=ROOT / "db/derived/infantry/cmbs_personnel_body_wave57.json")
    parser.add_argument("--body-catalog-ref")
    parser.add_argument("--descriptor-assets", type=Path,
                        help="materialized private descriptor asset bindings JSON")
    parser.add_argument("--descriptor-reservations", type=Path)
    parser.add_argument("--body-name-reservations", type=Path)
    parser.add_argument("--appearance-row-reservations", type=Path)
    parser.add_argument("--result-ids", help="comma-separated source appearance result ids")
    parser.add_argument("--primary-bindings", type=Path,
                        help="aio.primary-native-row-bindings.v1 document from the primary owner; "
                             "supplies the primary-kind0 condition crosswalk")
    parser.add_argument("--primary-bindings-ref",
                        help="pack-relative reference recorded for the primary bindings document")
    parser.add_argument("--private-primary-rows", type=Path,
                        help="optional aio.primary-native-rows.v1 document; verified against "
                             "private_row_complete resolutions")
    parser.add_argument("--root-profile-requests", type=Path,
                        help="resolved root profile-request batch; when supplied the result ids "
                             "are selected from its RESOLVED records instead of a fixed sample")
    parser.add_argument("--identity-registry", type=Path, default=None,
                        help="optional permanent wire identity ledger JSON; allocates permanent "
                             "appearance keys decoupled from 0x140+ordinal")
    parser.add_argument("--pack-id", type=str, default="aio_cmbs_runtime",
                        help="pack_id owner recorded in --identity-registry")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result_ids = None
    if args.result_ids:
        result_ids = tuple(int(value) for value in args.result_ids.split(",") if value.strip())
    if args.root_profile_requests:
        if result_ids:
            raise ValueError("--result-ids and --root-profile-requests are mutually exclusive")
        batch = _load(args.root_profile_requests)
        schema = batch.get("schema") if isinstance(batch, dict) else None
        if not isinstance(schema, str) or not schema.startswith(appearance.ROOT_PROFILE_REQUESTS_SCHEMA_PREFIX):
            raise ValueError(
                f"root profile requests {args.root_profile_requests} is not an "
                f"{appearance.ROOT_PROFILE_REQUESTS_SCHEMA_PREFIX}* document")
        selected = sorted({record["source_appearance_result_id"]
                           for record in batch.get("records") or []
                           if isinstance(record, dict)
                           and record.get("status") == "RESOLVED"
                           and type(record.get("source_appearance_result_id")) is int})
        if not selected:
            raise ValueError("root profile requests resolved no appearance result ids")
        result_ids = tuple(selected)
    skin_catalog = _load(args.skin_catalog) if args.skin_catalog else None
    body_catalog = _load(args.body_catalog) if args.body_catalog else None
    descriptor_assets = _load(args.descriptor_assets) if args.descriptor_assets else None
    if args.descriptor_catalog:
        catalog = _load(args.descriptor_catalog)
        bindings: dict[str, dict[str, Any]] = {}
        for model in catalog.get("models") or []:
            descriptor_id = model.get("source_static_equipment_descriptor_id")
            if type(descriptor_id) is not int:
                continue
            textures = []
            for texture in catalog.get("textures") or []:
                if descriptor_id in (texture.get("source_static_equipment_descriptor_ids") or []):
                    textures.append({
                        "source_filename": texture.get("source_filename"),
                        "target_filename": texture.get("target_filename"),
                        "source_materialized_path": str(Path(args.descriptor_catalog).parent / (texture.get("target_path") or "")),
                        "target_pack_path": f"assets/textures/{texture.get('target_filename')}",
                        "size_bytes": texture.get("size_bytes"),
                        "status": texture.get("status"),
                    })
            bindings[str(descriptor_id)] = {
                "source_static_equipment_descriptor_id": descriptor_id,
                "target_filename": model.get("target_filename"),
                "target_pack_path": f"assets/models/{model.get('target_filename')}",
                "source_materialized_path": str(Path(args.descriptor_catalog).parent / (model.get("target_path") or "")),
                "status": model.get("status"),
                "textures": textures,
            }
        descriptor_assets = bindings
    descriptor_reservations = _load(args.descriptor_reservations) if args.descriptor_reservations else None
    body_name_reservations = _load(args.body_name_reservations) if args.body_name_reservations else None
    appearance_reservations = _load(args.appearance_row_reservations) if args.appearance_row_reservations else None
    result = build_personnel_appearance_private_rows(
        args.root,
        result_ids=result_ids,
        skin_catalog=skin_catalog,
        skin_catalog_ref=args.skin_catalog_ref,
        skin_output_dir=args.skin_output_dir,
        body_catalog=body_catalog,
        body_catalog_ref=args.body_catalog_ref,
        body_source_dir=args.body_source_dir,
        body_alias_output=args.body_alias_output,
        descriptor_asset_bindings=descriptor_assets,
        materialize_descriptors_dir=args.materialize_descriptors,
        descriptor_manifest=args.descriptor_manifest,
        descriptor_tag_context=args.descriptor_tag_context,
        descriptor_reservations=descriptor_reservations,
        body_name_reservations=body_name_reservations,
        appearance_row_reservations=appearance_reservations,
        identity_registry=args.identity_registry,
        pack_id=args.pack_id,
        primary_bindings_path=args.primary_bindings,
        primary_bindings_ref=args.primary_bindings_ref,
        private_primary_rows_path=args.private_primary_rows,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.root_profile_requests:
        result["request_selection"] = {
            "mode": "root_profile_requests",
            "root_profile_requests_ref": Path(args.root_profile_requests).as_posix(),
            "resolved_result_ids": list(result["requested_result_ids"]),
        }
    else:
        result["request_selection"] = {
            "mode": "explicit_result_ids",
            "result_ids": list(result["requested_result_ids"]),
        }
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")
    print(f"complete_private_rows={result['summary']['complete_private_rows']} "
          f"blocked_rows={result['summary']['blocked_rows']} "
          f"descriptor_rows={result['summary']['private_descriptor_rows']} "
          f"body_name_rows={result['summary']['private_body_name_rows']} "
          f"pack_asset_files={len(result['pack_asset_index'])} "
          f"condition_mapped_slots="
          f"{sum(1 for row in result['rows'] for slot in row['slot_condition_projection'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
