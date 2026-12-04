#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CMX2 All-in-One Mod - Host Runtime Record Converter (host_converter.py)
Converts normalized formations into CMSF2 runtime records based on
db/compat/cmsf2_fieldmap.json.

Conforms to PLAN.md §2.7 and pack_contract.md §4.
Outputs db/derived/runtime_<title>_to_cmsf2.json containing records formatted as:
  {
    "token": persistent_host_token_from_title_identity_map,
    "source_id": id,
    "source_token": source_token,
    "echelon": echelon,
    "children17_host_ids": [...],
    "display_name": display_name,
    "side_hint": null (or explicit integer),
    "side_resolution": "inherit_from_toe_parent",
    "year_range": {"start_month": 0, "start_year": 0, "end_month": 1, "end_year": 100},
    "caps": [...]
  }
"""

import argparse
import copy
import datetime
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

RUNTIME_CONVERTER_VERSION = 3


def load_json(path: Path) -> Any:
    if not path.exists():
        raise FileNotFoundError(f"Required file not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _apply_formation_overrides(
    formations: List[Dict[str, Any]], db_dir: Path
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Build an effective view from the documented override shapes, leaving source JSON untouched."""
    dictionaries: Dict[str, Dict[int, str]] = {}
    for title in {str(row.get("source_title", "CMSF2")).lower() for row in formations}:
        dictionary_path = db_dir / "dictionaries" / f"{title}_names.json"
        dictionary: Dict[int, str] = {}
        if dictionary_path.exists():
            for item in load_json(dictionary_path):
                if item.get("source_section") == "Name":
                    index = item.get("source_index")
                    if _is_int(index):
                        dictionary[index] = str(item.get("text", ""))
        dictionaries[title] = dictionary

    effective = copy.deepcopy(formations)
    events: List[Dict[str, Any]] = []

    def record(formation: Dict[str, Any], path: str, override: Any) -> None:
        events.append({
            "source_id": formation["id"],
            "field_path": path,
            "source_ref": _source_ref_at(formation, path),
            "override": copy.deepcopy(override),
        })

    source_by_id = {row.get("id"): row for row in formations}
    for formation in effective:
        source = source_by_id.get(formation.get("id"), formation)
        if formation.get("override") is not None:
            raise ValueError(f"formation {formation['id']} top-level override has no supported field semantics")
        for field_name in ("token", "echelon", "side_code"):
            wrapper = formation.get(field_name)
            if not isinstance(wrapper, dict):
                continue
            override = wrapper.get("override")
            if override is None:
                continue
            if field_name == "token":
                raise ValueError(
                    f"formation {formation['id']} token.override changes persistent source identity; "
                    "use an explicit identity migration"
                )
            valid = (_is_int(override) if field_name == "echelon" else
                     (override is None or _is_int(override)))
            if not valid:
                raise ValueError(f"formation {formation['id']} {field_name}.override must be an integer scalar")
            if field_name == "echelon" and not 0 <= override <= 8:
                raise ValueError(f"formation {formation['id']} echelon.override must be between 0 and 8")
            wrapper["value"] = override
            record(source, f"{field_name}.value", override)

        name_ref = formation.get("name_ref")
        if isinstance(name_ref, dict) and name_ref.get("override") is not None:
            override = name_ref["override"]
            allowed = {"prefix_idx", "suffix_idx", "prefix_text", "suffix_text", "full_name"}
            if not isinstance(override, dict) or set(override) - allowed:
                raise ValueError(f"formation {formation['id']} name_ref.override must use only {sorted(allowed)}")
            for key, value in override.items():
                expects_int = key.endswith("_idx")
                if (expects_int and not _is_int(value)) or (not expects_int and not isinstance(value, str)):
                    raise ValueError(f"formation {formation['id']} name_ref.override.{key} has invalid type")
                if expects_int and value not in dictionaries.get(
                    str(formation.get("source_title", "CMSF2")).lower(), {}
                ):
                    raise ValueError(f"formation {formation['id']} name_ref.override.{key} references a missing Name entry")
                name_ref[key] = value
            dictionary = dictionaries.get(str(formation.get("source_title", "CMSF2")).lower(), {})
            if "prefix_idx" in override and "prefix_text" not in override:
                name_ref["prefix_text"] = dictionary.get(name_ref["prefix_idx"], "")
            if "suffix_idx" in override and "suffix_text" not in override:
                name_ref["suffix_text"] = dictionary.get(name_ref["suffix_idx"], "")
            if "full_name" not in override and ("prefix_idx" in override or "suffix_idx" in override):
                name_ref["full_name"] = f"{name_ref.get('prefix_text', '')} {name_ref.get('suffix_text', '')}".strip()
            elif "full_name" not in override and ("prefix_text" in override or "suffix_text" in override):
                name_ref["full_name"] = f"{name_ref.get('prefix_text', '')} {name_ref.get('suffix_text', '')}".strip()
            record(source, "name_ref", override)

        year = formation.get("year")
        if isinstance(year, dict) and year.get("override") is not None:
            override = year["override"]
            allowed = {"start_month", "start_year", "end_month", "end_year", "f271_filter_code"}
            if not isinstance(override, dict) or set(override) - allowed:
                raise ValueError(f"formation {formation['id']} year.override must use only {sorted(allowed)}")
            for key, value in override.items():
                if (key == "f271_filter_code" and not isinstance(value, str)) or (
                    key != "f271_filter_code" and not _is_int(value)
                ):
                    raise ValueError(f"formation {formation['id']} year.override.{key} has invalid type")
                year[key] = value
            record(source, "year", override)

        children = formation.get("children17")
        if isinstance(children, dict) and children.get("override") is not None:
            override = children["override"]
            if not isinstance(override, dict) or set(override) != {"slots"} or not isinstance(override["slots"], list):
                raise ValueError(f"formation {formation['id']} children17.override must be {{'slots': [...]}}")
            if len(override["slots"]) != len(children.get("slots", [])):
                raise ValueError(f"formation {formation['id']} children17.override must replace the complete slot list")
            for slot in override["slots"]:
                allowed_slot_keys = {
                    "slot_index", "count", "type_tag", "type_name", "target_id", "param1", "param2",
                    "evidence", "necessity", "source_ref", "note",
                }
                required_slot_keys = {"slot_index", "count", "type_tag", "target_id"}
                if (not isinstance(slot, dict) or required_slot_keys - set(slot)
                        or set(slot) - allowed_slot_keys):
                    raise ValueError(f"formation {formation['id']} children17.override contains an incomplete slot")
                if any(not _is_int(slot[key]) for key in ("slot_index", "count", "type_tag", "target_id")):
                    raise ValueError(f"formation {formation['id']} children17.override contains a non-integer slot field")
                if any(key in slot and not _is_int(slot[key]) for key in ("param1", "param2")):
                    raise ValueError(f"formation {formation['id']} children17.override contains a non-integer parameter")
                if any(key in slot and not isinstance(slot[key], str)
                       for key in ("type_name", "evidence", "necessity", "source_ref", "note")):
                    raise ValueError(f"formation {formation['id']} children17.override contains a non-string slot field")
            children["slots"] = copy.deepcopy(override["slots"])
            children["active_count"] = sum(1 for slot in children["slots"] if slot.get("count", 0) > 0)
            record(source, "children17", override)

    return effective, events


def _source_ref_at(formation: Dict[str, Any], path: str) -> Optional[str]:
    root = path.split(".", 1)[0]
    value = formation.get(root)
    return value.get("source_ref") if isinstance(value, dict) else None


# Per-title host token bands (pack_contract §3.2). Allocation is persisted by
# (source_title, source_token); source order is not an identity.
#   cmbs 482 -> 7000..7481      cmcw 831 -> 20000..20830
#   cmbn 1726 -> 10000..11725   cmrt 985 -> 12000..12984
#   cmfi 3062 -> 14000..17061   cmfb 1338 -> 18000..19337
TOKEN_BANDS = {
    "cmbs": 7000,
    "cmcw": 20000,
    "cmbn": 10000,
    "cmrt": 12000,
    "cmfi": 14000,
    "cmfb": 18000,
}
TOKEN_BAND_LIMITS = {
    "cmbs": 7999,
    "cmcw": 21999,
    "cmbn": 11999,
    "cmrt": 13999,
    "cmfi": 17999,
    "cmfb": 19999,
}


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def records_sha256(records: List[Dict[str, Any]]) -> str:
    """Digest normalized runtime records to detect edits to a cached result."""
    payload = json.dumps(records, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _read_legacy_assignments(
    db_dir: Path,
    source_title: str,
    *,
    runtime_file: Optional[Path] = None,
) -> Dict[int, int]:
    """Seed the persistent identity map from the last generated runtime cache."""
    resolved_runtime = (
        Path(runtime_file)
        if runtime_file is not None
        else (db_dir / "derived" / f"runtime_{source_title.lower()}_to_cmsf2.json")
    )
    if not resolved_runtime.exists():
        return {}
    runtime = load_json(resolved_runtime)
    assignments: Dict[int, int] = {}
    for record in runtime.get("records", []):
        source_token = record.get("source_token")
        host_token = record.get("token")
        if isinstance(source_token, bool) or not isinstance(source_token, int) or source_token <= 0:
            raise ValueError(f"legacy runtime has invalid source_token for {source_title}: {source_token!r}")
        if isinstance(host_token, bool) or not isinstance(host_token, int) or host_token <= 0:
            raise ValueError(f"legacy runtime has invalid host token for {source_title}: {host_token!r}")
        if source_token in assignments:
            raise ValueError(f"legacy runtime repeats {source_title} source_token {source_token}")
        assignments[source_token] = host_token
    return assignments


def _write_identity_map(path: Path, state: Dict[str, Any]) -> None:
    """Atomically persist the validated identity map beside its destination."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=path.name + ".", suffix=".tmp", delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            json.dump(state, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def _allocate_host_tokens(
    title: str,
    formations: List[Dict[str, Any]],
    db_dir: Path,
    identity_map_path: Path,
    token_base: int = None,
    allow_token_migration: bool = False,
    persist_identity_map: bool = True,
    *,
    runtime_file: Optional[Path] = None,
) -> Tuple[Dict[int, int], List[Dict[str, int]], Optional[Dict[str, Any]]]:
    """Return source-id to persistent host-token mapping and any explicit migrations."""
    title_key = title.lower()
    source_title = title.upper()
    source_ids: Set[int] = set()
    source_tokens: Set[int] = set()
    source_token_by_id: Dict[int, int] = {}
    for formation in formations:
        source_id = formation.get("id")
        if isinstance(source_id, bool) or not isinstance(source_id, int) or source_id <= 0:
            raise ValueError(f"{source_title} has invalid source formation id {source_id!r}")
        if source_id in source_ids:
            raise ValueError(f"{source_title} repeats source formation id {source_id}")
        source_ids.add(source_id)
        actual_title = str(formation.get("source_title", source_title)).upper()
        if actual_title != source_title:
            raise ValueError(f"formation {source_id} belongs to {actual_title}, not {source_title}")
        token_obj = formation.get("token", {})
        source_token = token_obj.get("value", source_id) if isinstance(token_obj, dict) else source_id
        if source_token is None:
            source_token = source_id
        if isinstance(source_token, bool) or not isinstance(source_token, int) or not 1 <= source_token <= 65535:
            raise ValueError(f"{source_title} formation {source_id} has invalid source_token {source_token!r}")
        if source_token in source_tokens:
            raise ValueError(f"{source_title} repeats source_token {source_token}")
        source_tokens.add(source_token)
        source_token_by_id[source_id] = source_token

    if title_key == "cmsf2":
        return {
            int(f["id"]): source_token_by_id[int(f["id"])]
            for f in formations
        }, [], None

    band_start = _token_band_start(title_key, token_base)
    default_start = TOKEN_BANDS[title_key]
    band_end = TOKEN_BAND_LIMITS[title_key]
    band_width = band_end - default_start
    band_end = band_start + band_width
    if band_start <= 0 or band_end > 65535:
        raise ValueError(f"host token range for {source_title} is outside u16: {band_start}..{band_end}")
    if band_start <= 631 or (band_start <= 5914 and band_end >= 5784):
        raise ValueError(
            f"host token range for {source_title} overlaps reserved CMSF2 tokens: "
            f"{band_start}..{band_end}"
        )

    state: Dict[str, Any] = {"schema_version": 1, "target_host": "CMSF2", "titles": {}}
    if identity_map_path.exists():
        loaded = load_json(identity_map_path)
        if loaded.get("schema_version") != 1 or loaded.get("target_host") != "CMSF2":
            raise ValueError(f"unsupported identity map format: {identity_map_path}")
        state = loaded
    title_state = state.setdefault("titles", {}).get(source_title, {})
    saved_entries = title_state.get("assignments", [])
    assignments: Dict[int, int] = {}
    for entry in saved_entries:
        source_token = entry.get("source_token")
        host_token = entry.get("host_token")
        if isinstance(source_token, bool) or not isinstance(source_token, int) or source_token <= 0:
            raise ValueError(f"identity map has invalid {source_title} source_token {source_token!r}")
        if isinstance(host_token, bool) or not isinstance(host_token, int) or host_token <= 0:
            raise ValueError(f"identity map has invalid {source_title} host_token {host_token!r}")
        if source_token in assignments:
            raise ValueError(f"identity map repeats {source_title} source_token {source_token}")
        assignments[source_token] = host_token
    if not assignments:
        assignments = _read_legacy_assignments(db_dir, source_title, runtime_file=runtime_file)

    if len(set(assignments.values())) != len(assignments):
        raise ValueError(f"{source_title} identity map assigns one host token to multiple source tokens")

    out_of_band = {source_token: host_token for source_token, host_token in assignments.items()
                   if not band_start <= host_token <= band_end}
    migrations: List[Dict[str, int]] = []
    if out_of_band:
        if not allow_token_migration:
            first_source, first_host = next(iter(out_of_band.items()))
            raise ValueError(
                f"{source_title} has historical host token {first_host} outside the current range "
                f"{band_start}..{band_end}; use --migrate-token-band to emit an explicit mapping"
            )
        occupied = {host for token, host in assignments.items() if token not in out_of_band}
        next_token = band_start
        for source_token, old_host in sorted(out_of_band.items(), key=lambda item: (item[1], item[0])):
            while next_token in occupied:
                next_token += 1
            if next_token > band_end:
                raise ValueError(f"{source_title} token range {band_start}..{band_end} is exhausted")
            assignments[source_token] = next_token
            occupied.add(next_token)
            next_token += 1

    occupied = set(assignments.values())
    active_tokens = set(source_token_by_id.values())
    for source_token in sorted(active_tokens - assignments.keys()):
        next_token = band_start
        while next_token in occupied:
            next_token += 1
        if next_token > band_end:
            raise ValueError(f"{source_title} token range {band_start}..{band_end} is exhausted")
        assignments[source_token] = next_token
        occupied.add(next_token)

    for formation in formations:
        source_token = source_token_by_id[int(formation["id"])]
        old_host = out_of_band.get(source_token)
        new_host = assignments[source_token]
        if old_host is not None and old_host != new_host:
            migrations.append({"source_id": int(formation["id"]), "source_token": source_token,
                              "old_host_token": old_host, "host_token": new_host})

    title_state = {
        "token_range": {"start": band_start, "end": band_end},
        "assignments": [
            {"source_token": source_token, "host_token": assignments[source_token]}
            for source_token in sorted(assignments)
        ],
    }
    state.setdefault("titles", {})[source_title] = title_state
    # Host token values are global in the middleware registry. Detect cross-title
    # conflicts in a persisted map rather than silently reusing a numeric token.
    owners: Dict[int, Tuple[str, int]] = {}
    for mapped_title, mapped_state in state["titles"].items():
        for entry in mapped_state.get("assignments", []):
            host_token = entry.get("host_token")
            source_token = entry.get("source_token")
            owner = owners.get(host_token)
            if owner is not None:
                raise ValueError(
                    f"host token {host_token} is assigned to both "
                    f"({owner[0]}, {owner[1]}) and ({mapped_title}, {source_token}); "
                    "resolve the identity-map collision explicitly"
                )
            owners[host_token] = (mapped_title, source_token)

    if persist_identity_map:
        _write_identity_map(identity_map_path, state)

    return {
        int(f["id"]): assignments[source_token_by_id[int(f["id"])]]
        for f in formations
    }, migrations, (state if not persist_identity_map else None)


def _token_band_start(source_title: str, token_base: int = None) -> int:
    """Resolve the band start for a foreign title. An explicit token_base overrides."""
    if token_base is not None:
        return int(token_base)
    key = str(source_title).lower()
    if key not in TOKEN_BANDS:
        raise ValueError(
            f"No token band reserved for source title '{source_title}'. "
            f"Known bands: {sorted(TOKEN_BANDS)}"
        )
    return TOKEN_BANDS[key]


def convert_formation_to_runtime(
    formation: Dict[str, Any],
    formation_token_map: Dict[int, int],
    fieldmap: Dict[str, Any],
    token_base: int = None,
    is_native_cmsf2: bool = False,
    formation_index: int = 0,
) -> Dict[str, Any]:
    """Convert one normalized formation into a CMSF2 runtime record."""
    source_id = formation["id"]
    source_title = formation.get("source_title", "CMSF2")
    source_token = formation.get("token", {}).get("value", source_id)
    if source_token is None:
        source_token = source_id

    # The batch allocator keys persistent assignments by source_token, then maps
    # this source record id to its host token for type-2 child resolution.
    host_token = formation_token_map.get(source_id)
    if host_token is None:
        raise ValueError(f"No host token allocated for {source_title} source formation {source_id}")

    # Echelon (must be 0, 4, 5, 6, 7, 8)
    echelon_val = formation.get("echelon", {}).get("value", 0)

    # Display name
    name_ref = formation.get("name_ref", {})
    display_name = name_ref.get("full_name", f"Formation_{source_id}")

    # Side code resolution
    side_obj = formation.get("side_code", {})
    side_evidence = side_obj.get("evidence", "UNKNOWN")
    side_raw_val = side_obj.get("value")

    if side_evidence == "UNKNOWN" or side_raw_val is None:
        side_hint = None
        side_resolution = "inherit_from_toe_parent"
    else:
        side_hint = int(side_raw_val)
        side_resolution = "explicit"
    if side_obj.get("override") is not None:
        side_hint = None if side_raw_val is None else int(side_raw_val)
        side_resolution = "inherit_from_toe_parent" if side_hint is None else "explicit"

    # Year range: pack_contract.md §4.1 documents start_year 0 / end_year 100 as
    # the deliberate cross-title era relaxation; a normalized year.override is
    # the only input that replaces it. The source words behind the normalized
    # values travel as provenance (year_range_source), never as decoded dates:
    # no verified native reader of the formation row consumes +0x14/+0x18 as a
    # date, and purchase availability comes from the roster records.
    year_obj = formation.get("year", {})
    year_range = {
        "start_month": year_obj.get("start_month", 0),
        "start_year": 0,
        "end_month": year_obj.get("end_month", 1),
        "end_year": 100,
    }
    if year_obj.get("override") is not None:
        year_range = {
            "start_month": year_obj.get("start_month", 0),
            "start_year": year_obj.get("start_year", 0),
            "end_month": year_obj.get("end_month", 1),
            "end_year": year_obj.get("end_year", 100),
        }
        year_range_source = {
            "kind": "explicit_override",
            "evidence": year_obj.get("evidence"),
            "source_ref": year_obj.get("source_ref"),
            "note": "normalized year.override replaced the cross-title relaxation",
        }
    elif is_native_cmsf2:
        year_range_source = {
            "kind": "native_host_row",
            "evidence": year_obj.get("evidence"),
            "source_ref": year_obj.get("source_ref"),
            "note": ("native CMSF2 projection: the runtime record keeps the "
                     "unrestricted window and claims no cross-title adaptation"),
        }
    else:
        year_range_source = {
            "kind": "cross_title_relaxation",
            "policy": "pack_contract.md §4.1 (start_year=0, end_year=100)",
            "start_year": 0,
            "end_year": 100,
            "source_evidence": year_obj.get("evidence"),
            "source_word_semantics": year_obj.get(
                "source_word_semantics", "NOT_EXPORTED"),
            "source_words": year_obj.get("source_words"),
            "f271_filter_code": year_obj.get("f271_filter_code"),
            "note": ("the four runtime values are the documented era relaxation, "
                     "not a decoded source service window; the source words are "
                     "carried verbatim and no native date semantics are asserted"),
        }

    # Children 17/26 slots conversion:
    # type_tag==2 references a sub-formation: its target_id must be remapped to child's host token
    # type_tag==3 is source-title-local: CMBS reads an option pool whose
    # candidates may resolve to several child kinds; this ID is not a host ID.
    # type_tag==4 references Combat Vehicle (table 0xE745D0 in CMFB / 0xC63610 in CMSF2, stride 0x26A8/0x24F8)
    children17_slots = formation.get("children17", {}).get("slots", [])
    converted_slots: List[Dict[str, Any]] = []
    caps_set: Set[str] = set()

    for slot in children17_slots:
        count = slot.get("count", 0)
        type_tag = slot.get("type_tag", 0)
        target_id = slot.get("target_id", 0)
        slot_index = slot.get("slot_index", 0)

        if count <= 0 or type_tag == 0:
            continue

        target_host_id = target_id
        if type_tag == 2:
            # Sub-formation: map to child's allocated host token
            target_host_id = formation_token_map.get(target_id, target_id)
        elif type_tag == 4:
            # Combat Vehicle: direct vehicle instance
            target_host_id = target_id
            caps_set.add("smoke_generator")
        elif type_tag == 3:
            # Preserve the CMBS source pool index. Its candidate set is not a
            # host capability; other titles retain their current behavior.
            target_host_id = target_id
            if str(formation.get("source_title", "")).upper() != "CMBS":
                caps_set.add("smoke_generator")
        elif type_tag == 7:
            # Minefield / IED
            caps_set.add("ied")
        elif type_tag == 10:
            # Air support / UAV
            caps_set.add("uav")

        converted_slots.append({
            "slot_index": slot_index,
            "count": count,
            "type_tag": type_tag,
            "type_name": slot.get("type_name", ""),
            "target_host_id": target_host_id,
            "source_target_id": target_id,
            "target_identity_domain": ("host_formation_token" if type_tag == 2 else
                                       f"{str(formation.get('source_title', 'UNKNOWN')).upper()}_type_tag_{type_tag}_index"),
            "param1": slot.get("param1", 0),
            "param2": slot.get("param2", 0),
            "source_evidence": slot.get("evidence"),
            "source_necessity": slot.get("necessity"),
            "source_ref": slot.get("source_ref"),
        })

    # Caps array sorted
    caps_list = sorted(list(caps_set))

    # Form exact runtime record
    runtime_record = {
        "token": host_token,
        "source_id": source_id,
        "source_token": source_token,
        "source_title": source_title,
        "echelon": echelon_val,
        "display_name": display_name,
        "side_hint": side_hint,
        "side_resolution": side_resolution,
        "year_range": year_range,
        "year_range_source": year_range_source,
        "children17_host_ids": converted_slots,
        "caps": caps_list,
    }

    return runtime_record


def convert_all(
    title: str,
    db_dir: Path,
    fieldmap_path: Path,
    token_base: int = None,
    verbose: bool = False,
    identity_map_path: Path = None,
    allow_token_migration: bool = False,
    persist_identity_map: bool = True,
    cache_context: Optional[Any] = None,
) -> Dict[str, Any]:
    """Execute batch conversion from database to runtime records."""
    from pack_runtime_context import compute_runtime_input_fingerprint

    formations_file = db_dir / "formations" / f"{title}.json"
    if not formations_file.exists():
        raise FileNotFoundError(f"Formations file not found: {formations_file}")

    source_formations = load_json(formations_file)
    formations, applied_overrides = _apply_formation_overrides(source_formations, db_dir)
    fieldmap = load_json(fieldmap_path)

    is_native_cmsf2 = (title.lower() == "cmsf2")

    source_title = title.upper()
    if cache_context is not None:
        effective_identity_map = cache_context.identity_map_read_path()
        legacy_runtime_file = cache_context.runtime_read_path(title)
        write_identity_target = cache_context.identity_map_stage_path()
    else:
        effective_identity_map = (
            Path(identity_map_path)
            if identity_map_path is not None
            else (db_dir / "identity" / "host_token_assignments.json")
        )
        legacy_runtime_file = None
        write_identity_target = effective_identity_map
    effective_base = None if is_native_cmsf2 else _token_band_start(title, token_base)
    host_token_map, token_migrations, pending_identity_map = _allocate_host_tokens(
        title=title,
        formations=formations,
        db_dir=db_dir,
        identity_map_path=effective_identity_map,
        token_base=token_base,
        allow_token_migration=allow_token_migration,
        persist_identity_map=False,
        runtime_file=legacy_runtime_file,
    )
    fingerprint_identity_map = effective_identity_map
    if persist_identity_map and pending_identity_map is not None and write_identity_target is not None:
        _write_identity_map(write_identity_target, pending_identity_map)
        pending_identity_map = None
        fingerprint_identity_map = write_identity_target

    runtime_records: List[Dict[str, Any]] = []
    side_resolution_counts: Dict[str, int] = {}
    caps_counts: Dict[str, int] = {}

    for idx, f in enumerate(formations):
        rec = convert_formation_to_runtime(
            formation=f,
            formation_token_map=host_token_map,
            fieldmap=fieldmap,
            token_base=effective_base,
            is_native_cmsf2=is_native_cmsf2,
            formation_index=idx,
        )
        rec["applied_overrides"] = [
            event for event in applied_overrides if event["source_id"] == int(f["id"])
        ]
        runtime_records.append(rec)

        res = rec["side_resolution"]
        side_resolution_counts[res] = side_resolution_counts.get(res, 0) + 1

        for c in rec["caps"]:
            caps_counts[c] = caps_counts.get(c, 0) + 1

    result = {
        "meta": {
            "title": title,
            "source_title": source_title,
            "target_host": "CMSF2",
            "token_base": (hex(token_base) if isinstance(token_base, int) else None),
            "token_band": ("native" if is_native_cmsf2 else f"{effective_base}-{TOKEN_BAND_LIMITS[title.lower()] - TOKEN_BANDS[title.lower()] + effective_base}"),
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "fieldmap_version": fieldmap.get("version", "1.0"),
            "input_fingerprint": compute_runtime_input_fingerprint(
                formations_file,
                fieldmap_path,
                identity_map_path=fingerprint_identity_map,
                token_base=token_base,
            ),
            "total_records": len(runtime_records),
            "token_range": {
                "min": min(r["token"] for r in runtime_records) if runtime_records else 0,
                "max": max(r["token"] for r in runtime_records) if runtime_records else 0,
            },
            "side_resolution_stats": side_resolution_counts,
            "capabilities_stats": caps_counts,
            "applied_overrides": applied_overrides,
        },
        "records": runtime_records,
    }
    result["meta"]["records_sha256"] = records_sha256(runtime_records)
    if token_migrations:
        result["meta"]["token_migrations"] = token_migrations
    if pending_identity_map is not None:
        result["_pending_identity_map"] = pending_identity_map

    return result


def main():
    parser = argparse.ArgumentParser(
        description="CMX2 All-in-One Mod - Host Runtime Converter (PLAN §2.7, pack_contract §4)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--title",
        default="cmsf2",
        help="Source title to convert (default: cmsf2)",
    )
    parser.add_argument(
        "--db-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "db",
        help="Path to database root directory (default: aio/db)",
    )
    parser.add_argument(
        "--fieldmap",
        type=Path,
        default=None,
        help="Path to fieldmap json (default: aio/db/compat/cmsf2_fieldmap.json)",
    )
    parser.add_argument(
        "--token-base",
        type=lambda x: int(x, 0),
        default=None,
        help="Override band start for foreign titles (default: per-title band from pack_contract §3.2)",
    )
    parser.add_argument(
        "--identity-map",
        type=Path,
        default=None,
        help="Persistent source_token to host_token assignments (default: <db-dir>/identity/host_token_assignments.json)",
    )
    parser.add_argument(
        "--migrate-token-band",
        action="store_true",
        help="Explicitly move historical assignments outside the configured title band and report old-to-new tokens",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Custom output JSON path (default: aio/db/derived/runtime_<title>_to_cmsf2.json)",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Working cache directory for runtime_<title>_to_cmsf2.json and identity/host_token_assignments.json",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable detailed log output",
    )

    args = parser.parse_args()

    from pack_runtime_context import DerivedCacheContext

    title = args.title.lower()
    db_dir = args.db_dir.resolve()
    if args.fieldmap:
        fieldmap_path = args.fieldmap.resolve()
    else:
        title_fm = db_dir / "compat" / f"{title}_fieldmap.json"
        fieldmap_path = title_fm if title_fm.exists() else (db_dir / "compat" / "cmsf2_fieldmap.json")

    cache_dir = args.cache_dir.resolve() if args.cache_dir else None
    identity_map_arg = args.identity_map.resolve() if args.identity_map else None
    cache_ctx = DerivedCacheContext(
        db_dir=db_dir,
        cache_dir=cache_dir,
        identity_map_path=identity_map_arg,
        allow_token_migration=args.migrate_token_band,
        persist_to_db=(cache_dir is None and identity_map_arg is None),
    )

    if args.output:
        out_path = args.output.resolve()
    elif cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        out_path = cache_ctx.runtime_write_path(title)
    else:
        derived_dir = db_dir / "derived"
        derived_dir.mkdir(parents=True, exist_ok=True)
        out_path = derived_dir / f"runtime_{title}_to_cmsf2.json"

    print(f"[host_converter] Converting title: '{title}' to target host: 'CMSF2'...")
    print(f"[host_converter] DB Directory: {db_dir}")
    print(f"[host_converter] Fieldmap: {fieldmap_path}")
    print(f"[host_converter] Token Base: {args.token_base if args.token_base is not None else 'per-title band'}")
    identity_map_path = cache_ctx.identity_map_read_path()

    try:
        conversion_result = convert_all(
            title=title,
            db_dir=db_dir,
            fieldmap_path=fieldmap_path,
            token_base=args.token_base,
            verbose=args.verbose,
            identity_map_path=identity_map_path,
            allow_token_migration=args.migrate_token_band,
            cache_context=cache_ctx,
        )
    except Exception as e:
        print(f"[host_converter] ERROR: Conversion failed: {e}", file=sys.stderr)
        sys.exit(1)

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(conversion_result, f, indent=2, ensure_ascii=False)

    meta = conversion_result["meta"]
    print(f"[host_converter] Successfully generated runtime records: {out_path}")
    print(f"[host_converter] ---------------- Conversion Statistics ----------------")
    print(f"[host_converter] Total Converted Formations: {meta['total_records']}")
    print(f"[host_converter] Allocated Token Range:      {meta['token_range']['min']} ~ {meta['token_range']['max']} (hex {hex(meta['token_range']['min'])} ~ {hex(meta['token_range']['max'])})")
    if meta.get("token_migrations"):
        print(f"[host_converter] Explicit token migrations: {len(meta['token_migrations'])} (see runtime metadata)")
    print(f"[host_converter] Side Resolution Policy:    {meta['side_resolution_stats']}")
    print(f"[host_converter] Detected Capability Tags:   {meta['capabilities_stats']}")
    print(f"[host_converter] --------------------------------------------------------")


if __name__ == "__main__":
    main()
