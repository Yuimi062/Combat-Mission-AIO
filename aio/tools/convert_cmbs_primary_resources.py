#!/usr/bin/env python3
"""Convert primary getter resource fields using a declared native consumer scope.

Produces sparse host-field write intents, never a complete primary record or
target primary identity. Non-sound resource reuse deliberately selects native
host asset variants.

With --sound-private-identity the sound-definition fields (+0x154 / +0x158)
target the AIO private definition ids published by build_resource_manifest.py
instead of the shared host rows, so a ported CMBS unit reads the CMBS audio while
the host's own rows, their names and their files stay untouched.

With --scope-source-primary-rows the same producer names only the sound
definitions the run's own primary rows reference (the run closure's personnel
weapon requests, class-1 station descriptors and appearance conditions), so the
requirement is a function of that run's formation/equipment demand instead of a
fixed title-wide list.  --sound-requirements-only writes just that section, which
is what lets a run build its private sound identity before the primary plans
carry +0x154/+0x158.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from .build_primary_consumer_evidence import _resource_registry
except ImportError:
    from build_primary_consumer_evidence import _resource_registry


def _raw(row: dict) -> bytes:
    return bytes.fromhex(row["name_window_raw_hex"] + row["consumed_parameters_3c_43_raw_hex"]
                         + row["opaque_suffix_44_53_raw_hex"])


def _variant(value: int, argument_class: str, cases: dict) -> int:
    if argument_class == "arg_le_1" or str(value) not in cases:
        return value
    return cases[str(value)][argument_class]


def _hex_int(value: str) -> int:
    return int(value.removeprefix("0x").removeprefix("0X"), 16)


def _capture_ref(path: Path) -> str:
    parts = path.parts
    return Path(*parts[1:]).as_posix() if parts and parts[0].lower() == "aio" else path.as_posix()


# The captured resource-name table is the CMBS sound-definition table. The
# primary getter's two +0x154/+0x158 fields are native indices into it, and the
# table's fallback consumer builds the playable name from the row name plus a
# decimal variant and appends ".wav" before the archive-store lookup. These
# constants are read-only coordinates, not a per-unit or per-sound mapping.
_SOUND_DEFINITION_TABLE = {
    "program": "cmbs_unpacked.exe",
    "name_base_va": "0x00D47AE4",
    "stride_bytes": 84,
    "accepted_index_count": 1258,
    "name_window_bytes": 60,
    "fallback_entry": "0x006D2BD0",
    "emitter_entry": "0x006D0ED0",
    "extension_appender": "0x00696B00",
    "extension_bytes_va": "0x00BAA690",
    "extension": ".wav",
}

# The smallarm row's own Packet_Sound field.  It is a native row offset, not a
# table index, and it is deliberately a separate constant from the table above:
# one is where the event id is stored, the other is what it indexes.
SMALLARM_SOUND_FIELD_OFFSET = 0x040


def _smallarm_sound_references(document: dict) -> list[dict[str, Any]]:
    """Name the smallarm row's +0x040 Packet_Sound requirement.

    ``aio.cmx2.smallarm-records.v1`` carries each source row's own bytes in
    ``rows[].source_head.row_hex``.  ``+0x040`` there is the Packet_Sound event
    id the Launcher/HeavyLauncher getter reads (row+0x40 -> vtable +0x114), and
    it indexes the same 0x54-stride definition table the primary getter reaches
    through +0x154/+0x158.  Until now only the primary pair fed this document, so
    a definition reachable solely through a smallarm row was never requested.

    This is the requirement side only: the AIO private id is derived later from
    ``source_resource_id`` (2048 + index) and is never carried here.
    """
    if document.get("schema") != "aio.cmx2.smallarm-records.v1":
        raise ValueError("smallarm sound references need aio.cmx2.smallarm-records.v1")
    rows = document.get("rows")
    if not isinstance(rows, list):
        raise ValueError(
            "smallarm sound references need rows[] as an array; a document without it would "
            "silently contribute no requirement")
    references: list[dict[str, Any]] = []
    # The row is hex text, so the length gate counts hex characters while the
    # value read below uses byte coordinates: a field at +0x40 needs 0x44 bytes,
    # i.e. 0x44 * 2 hex characters.
    needed_hex_chars = (SMALLARM_SOUND_FIELD_OFFSET + 4) * 2
    for position, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(
                f"smallarm sound references: rows[{position}] is not an object; a malformed row "
                "must not be dropped from the requirement")
        source_smallarm_id = row.get("source_smallarm_id")
        head = row.get("source_head")
        if not isinstance(head, dict):
            raise ValueError(
                f"smallarm sound references: rows[{position}] (source_smallarm_id "
                f"{source_smallarm_id!r}) has no source_head object, so its +0x040 field is "
                "not readable; refusing instead of dropping the requirement")
        raw_hex = head.get("row_hex")
        if not isinstance(raw_hex, str):
            raise ValueError(
                f"smallarm sound references: rows[{position}] (source_smallarm_id "
                f"{source_smallarm_id!r}) source_head.row_hex is not a string; refusing instead "
                "of dropping the requirement")
        if len(raw_hex) < needed_hex_chars:
            raise ValueError(
                f"smallarm sound references: rows[{position}] (source_smallarm_id "
                f"{source_smallarm_id!r}) row_hex holds {len(raw_hex)} hex characters, fewer "
                f"than the {needed_hex_chars} needed to reach +0x{SMALLARM_SOUND_FIELD_OFFSET:X}.."
                f"+0x{SMALLARM_SOUND_FIELD_OFFSET + 4:X}; refusing instead of dropping the "
                "requirement")
        try:
            raw = bytes.fromhex(raw_hex[:needed_hex_chars])
        except ValueError as exc:
            raise ValueError(
                f"smallarm sound references: rows[{position}] (source_smallarm_id "
                f"{source_smallarm_id!r}) source_head.row_hex is not valid hex: {exc}") from exc
        # Byte coordinates into the decoded row, never into the hex text.
        value = int.from_bytes(
            raw[SMALLARM_SOUND_FIELD_OFFSET:SMALLARM_SOUND_FIELD_OFFSET + 4], "little")
        if value == 0:
            # A zero event id is the source's own "no sound" value, not a gap.
            continue
        references.append({
            "kind": "smallarm",
            "source_smallarm_id": source_smallarm_id,
            "source_name": head.get("name1_text"),
            "field": "sound_event_id",
            "row_offset_bytes": SMALLARM_SOUND_FIELD_OFFSET,
            "value_u32": value,
            "consumer": ("Launcher/HeavyLauncher vtable +0x114 getter (row+0x40); CMBS "
                         "0x005C2260 -> FUN_006D31F0, CMSF2 FUN_005BBF70 -> FUN_006CAE60"),
            "evidence": "smallarm records producer: rows[].source_head.row_hex",
        })
    return references


def _sound_definition_requirements(views: dict, localized: set, needed: set,
                                   primary_rule: dict, rule: dict, registry_ref: str,
                                   scope_source_primary_rows: set[int] | None = None,
                                   extra_references: list[dict[str, Any]] | None = None) -> dict:
    """Name the sound definitions the captured primary getter actually references.

    This only resolves the requirement side: the native table index and its
    definition name. Turning that name into exact .wav archive entries needs the
    source archive index and is done by build_resource_manifest.py, which owns
    the BRZ TOC reader and the native duplicate-selection rule.

    ``scope_source_primary_rows`` restricts the same producer to the source
    primary rows one run actually demands (the closure's personnel weapon
    requests, class-1 station descriptors and appearance conditions).  The
    requirement then names only the definitions those rows reference, so the
    export is a function of the run's own formation/equipment demand and never
    a fixed title-wide list.  ``needed`` must already be the scoped closure:
    this function only records which rows referenced each definition.
    """
    references: dict[int, list] = {}
    zero_gate: list[dict] = []
    for source_row in primary_rule["source"]["rows"]:
        for field_name, field in source_row["field_projection"].items():
            offset = field["row_offset_bytes"]
            if offset not in (0x154, 0x158):
                continue
            value = field["value_u32"]
            reference = {
                "primary_index": source_row["native_row_index"],
                "primary_key": source_row["reader_key"]["value_u32"],
                "field": field_name,
                "row_offset_bytes": offset,
                "value_u32": value,
                "getter_store_instruction_address": field.get("getter_store_instruction_address"),
            }
            if value == 0:
                zero_gate.append({**reference, "status": "verified_zero_gate_literal",
                                  "reason": rule["zero_scope"]})
            else:
                references.setdefault(value, []).append(reference)

    # Requirements a caller names explicitly (today: the smallarm row's +0x040
    # Packet_Sound id).  ``needed`` is the caller's set, so it is copied before
    # the extra ids join it: the primary closure the caller built must stay the
    # object it passed in.  Nothing here decides whether a definition is
    # exportable - a reference whose row is not in the captured reader range, sits
    # in a localized name group or carries an empty name keeps the status this
    # function already assigns, and the private export path only takes
    # SOUND_DEFINITION_NAME_RESOLVED rows.  Name uniqueness is not decided here:
    # this function only grades localized / empty / outside-range.
    extra = list(extra_references or [])
    if extra:
        needed = set(needed)
        for reference in extra:
            value = int(reference.get("value_u32") or 0)
            if value == 0:
                continue
            references.setdefault(value, []).append(reference)
            needed.add(value)

    wrapper_branches: dict[int, list] = {}
    for base_text, cases in rule["source"]["wrapper_cases"].items():
        base = int(base_text)
        wrapper_branches.setdefault(base, []).append({
            "source_base_resource": base, "argument_class": "arg_le_1", "result_resource": base})
        for argument_class, result in cases.items():
            wrapper_branches.setdefault(int(result), []).append({
                "source_base_resource": base, "argument_class": argument_class,
                "result_resource": int(result)})

    definitions = []
    for source_id in sorted(needed):
        row = views.get(source_id)
        if row is None:
            definitions.append({
                "source_resource_id": source_id, "definition_name": None,
                "status": "SOURCE_RESOURCE_ID_OUTSIDE_CAPTURED_READER_RANGE",
                "referenced_by": references.get(source_id, []),
                "wrapper_branches": wrapper_branches.get(source_id, []),
            })
            continue
        raw = _raw(row)
        name = row["name_key_display"]
        if source_id in localized:
            status = "EXCLUDED_LOCALIZED_GENERATED_NAME"
        elif not name:
            status = "EMPTY_DEFINITION_NAME"
        else:
            status = "SOUND_DEFINITION_NAME_RESOLVED"
        definitions.append({
            "source_resource_id": source_id,
            "definition_name": name,
            "status": status,
            "name_window_raw_hex": row["name_window_raw_hex"],
            "name_termination_status": row["name_termination_status"],
            "emitted_parameters_raw_hex": raw[60:80].hex(),
            "localization_flag": raw[76],
            "capture_ref": row["capture_ref"],
            "referenced_by": references.get(source_id, []),
            "wrapper_branches": wrapper_branches.get(source_id, []),
        })

    counts = Counter(item["status"] for item in definitions)
    # Private definition keys are one namespace across every installed pack and
    # the runtime module refuses one name for two ids, so two source definitions
    # that share a name (casefold) cannot both ship under the plain private key.
    # The grouping is taken from the *whole* captured source table, never from
    # this run's scope: a scope-dependent suffix would give the same source id a
    # different key in a single-pack and a multi-pack install.  Only these
    # conflicting members are suffixed downstream; every other key is unchanged.
    name_members: dict[str, list[int]] = {}
    for resource_id, row in sorted(views.items()):
        if resource_id in localized:
            continue
        display = row.get("name_key_display")
        if not isinstance(display, str) or not display:
            continue
        name_members.setdefault(display.casefold(), []).append(int(resource_id))
    definition_name_conflicts = {
        key: sorted(members) for key, members in sorted(name_members.items())
        if len(members) > 1}
    scope_rows = (sorted(scope_source_primary_rows)
                  if scope_source_primary_rows is not None
                  else sorted(row["native_row_index"] for row in primary_rule["source"]["rows"]))
    # Provenance for the explicitly named references, grouped by kind. Emitted
    # only when a caller passes them, so a run without --smallarm-records writes
    # exactly the document it wrote before.
    extra_scope: list[dict[str, Any]] = []
    if extra:
        by_kind: dict[str, list[dict[str, Any]]] = {}
        for reference in extra:
            by_kind.setdefault(str(reference.get("kind") or "unspecified"), []).append(reference)
        for kind, items in sorted(by_kind.items()):
            offsets = sorted({int(item.get("row_offset_bytes") or 0) for item in items})
            if kind == "mortar_profile":
                source_ids = sorted({int(item["source_profile_id"]) for item in items
                                     if item.get("source_profile_id") is not None})
                field_name = "profile_sound_definition_id"
                rule = ("these class-3 profiles name the definition through their own "
                        "source +0xE8 field; the definition is still graded here only by "
                        "localized group, empty name and captured-range membership, and the "
                        "private export ships only SOUND_DEFINITION_NAME_RESOLVED rows")
            elif kind == "class5_pool":
                source_ids = sorted({int(item["source_pool_index"]) for item in items
                                     if item.get("source_pool_index") is not None})
                field_name = "pool_row_sound_definition_id"
                rule = ("these class-5 pool rows name the definition through their own "
                        "source +0x28 field; the definition is still graded here only by "
                        "localized group, empty name and captured-range membership, and the "
                        "private export ships only SOUND_DEFINITION_NAME_RESOLVED rows")
            else:
                source_ids = sorted({int(item.get("source_smallarm_id")) for item in items
                                     if item.get("source_smallarm_id") is not None})
                field_name = "sound_event_id"
                rule = ("these rows name the definition through their own row bytes; the "
                        "definition is still graded here only by localized group, empty name "
                        "and captured-range membership, and the private export ships only "
                        "SOUND_DEFINITION_NAME_RESOLVED rows")
            extra_scope.append({
                "kind": kind,
                "field": field_name,
                "row_offset_bytes": offsets[0] if len(offsets) == 1 else offsets,
                "source_ids": source_ids,
                "definition_ids": sorted({int(item.get("value_u32") or 0) for item in items
                                          if int(item.get("value_u32") or 0) != 0}),
                "rule": rule,
            })
    document = {
        "schema": "aio.sound-definition-requirements.v1",
        "record_domain": "CMBS native resource-name table index, which the captured fallback consumer plays as a sound definition",
        "requirement_class": (
            "captured primary getter pair fields (+0x154/+0x158) and their native wrapper "
            "branch results, plus the explicitly named smallarm row sound fields (+0x040)"
            if extra else
            "captured primary getter pair fields (+0x154/+0x158) and their native wrapper branch results"),
        "scope": {
            "kind": ("run_primary_demand" if scope_source_primary_rows is not None
                     else "captured_primary_rows"),
            "source_primary_rows": scope_rows,
            "row_count": len(scope_rows),
            "rule": ("the run's own primary scope (personnel weapon requests, class-1 station "
                     "descriptors and appearance conditions) selects the source primary rows; "
                     "their +0x154/+0x158 values and the wrapper branches reachable from those "
                     "values are the only requirements")
            if not extra else
            ("the run's own primary scope (personnel weapon requests, class-1 station "
             "descriptors and appearance conditions) selects the source primary rows; "
             "their +0x154/+0x158 values, the wrapper branches reachable from those values "
             "and the explicitly named smallarm row sound fields (+0x040) are the requirements"),
        },
        "source_table": {
            **_SOUND_DEFINITION_TABLE,
            "capture_ref": registry_ref,
        },
        "candidate_rule": {
            "bare_candidate": "definition name + '.wav'",
            "numbered_candidate": "definition name + ' ' + unsigned decimal index + '.wav'",
            "selection": ("FUN_006D2BD0 probes the bare name first; the bare file is played only when "
                          "'<name>.wav' exists and '<name> 0.wav' does not. Otherwise it probes "
                          "'<name> 0.wav', '<name> 1.wav', ... and plays a random index in the "
                          "consecutive existing range."),
            "stop_rule": "The first missing decimal number terminates the numbered sequence; gaps are never skipped.",
            "extension_stage": ("FUN_00696B00 appends the literal '.wav' from 0x00BAA690 before the "
                                "archive-store lookup; FUN_006D0ED0 is the emitter."),
            "evidence": [
                "analysis/native_tasks/primary-resource-consumer-rule.json#/source",
                "/cmbs_unpacked.exe FUN_006D2BD0 (fallback) and FUN_006D0ED0 (emitter)",
                "/cmbs_unpacked.exe FUN_00696B00 appends '.wav' and tests the store map",
            ],
        },
        "definitions": definitions,
        "definition_name_conflicts": definition_name_conflicts,
        "zero_gate_literals": zero_gate,
        "summary": {
            "definitions": len(definitions),
            "resolved_definition_names": counts.get("SOUND_DEFINITION_NAME_RESOLVED", 0),
            "excluded_localized": counts.get("EXCLUDED_LOCALIZED_GENERATED_NAME", 0),
            "empty_definition_names": counts.get("EMPTY_DEFINITION_NAME", 0),
            "outside_captured_range": counts.get("SOURCE_RESOURCE_ID_OUTSIDE_CAPTURED_READER_RANGE", 0),
            "zero_gate_literals": len(zero_gate),
        },
        "limits": [
            "This names requirements only. It does not enumerate .wav archive entries, assert that any variant exists, or copy bytes.",
            "The captured getter dispatch is conditional; which caller branch emits each pair value and the runtime wrapper argument class are not reconstructed here.",
            "Localized name groups are excluded: their names are generated by the native country-prefix stage, so no static file name is claimed.",
            "Wrapper-only resources are branch targets, not values observed in the captured primary fields.",
            "A definition name is not a file name; the decimal-variant probe is applied against the real source archive index by build_resource_manifest.py.",
            "A scoped requirement is a subset of the captured title table, not a claim that the unscoped definitions are absent from the source.",
        ],
    }
    if extra_scope:
        document["scope"]["extra_reference_scopes"] = extra_scope
        document["limits"].append(
            "The smallarm row references are named by the caller from the row's own +0x040 "
            "bytes; a reference outside the captured reader range, inside a localized name "
            "group or with an empty name stays unexportable and is reported by its status, "
            "never by substituting the host registry index. This producer does not test "
            "whether a definition name is unique.")
    return document


_PLUS150_GATE_SPECS = {
    "source": {
        "entry": "005be2d0", "base": "00a9b90e", "receiver_register": "ESI",
        "receiver_setup": "005be2d6 MOV ESI,ECX",
        "addresses": ["005be2d0", "005be2d5", "005be2d6", "005be2d8", "005be2da", "005be2e1", "005be2e7", "005be2ea"],
        "texts": ["CMP byte ptr [ESP + 0x4],0x0", "PUSH ESI", "MOV ESI,ECX", "JNZ 0x005be2fa",
                  "IMUL EAX,dword ptr [ESI + 0x64],0x2d8", "MOV EAX,dword ptr [EAX + 0xbfaa00]",
                  "LEA EAX,[EAX + EAX*0x2]", "CMP byte ptr [EAX*0x4 + 0xa9b90e],0x0"],
        "ref_sites": {0: "005be2ea", 1: "005bd6a6", 2: "006c403e"},
        "ref_bytes": {0: "803c850eb9a90000", 1: "803c850fb9a90000", 2: "8b0c8510b9a900"},
    },
    "target": {
        "entry": "005b80a0", "base": "00a86ece", "receiver_register": "ECX",
        "receiver_setup": "entry receiver preserved in ECX",
        "addresses": ["005b80a0", "005b80a5", "005b80a7", "005b80aa", "005b80ad", "005b80b3", "005b80b6"],
        "texts": ["CMP byte ptr [ESP + 0x4],0x0", "JNZ 0x005b80c5", "MOV EAX,dword ptr [ECX + 0x5c]",
                  "SHL EAX,0x9", "MOV EAX,dword ptr [EAX + 0xbf3e90]",
                  "LEA EAX,[EAX + EAX*0x2]", "CMP byte ptr [EAX*0x4 + 0xa86ece],0x0"],
        "ref_sites": {0: "005b80b6", 1: "005b7505", 2: "006bbdce"},
        "ref_bytes": {0: "803c85ce6ea80000", 1: "803c85cf6ea80000", 2: "8b0c85d06ea800"},
    },
}


def _validate_gate_listing(side: str, cfg_data: dict) -> list[dict[str, Any]]:
    spec = _PLUS150_GATE_SPECS[side]
    if cfg_data.get("entry_address", "").lower() != spec["entry"]:
        raise ValueError(f"{side} +0x150 CFG has unexpected entry address")
    instructions = {
        item.get("address", "").lower(): item
        for block in cfg_data.get("blocks", [])
        for item in block.get("instructions", [])
    }
    out = []
    for address, expected_text in zip(spec["addresses"], spec["texts"]):
        item = instructions.get(address)
        if item is None or item.get("text") != expected_text:
            raise ValueError(f"{side} +0x150 gate Listing mismatch at {address}")
        raw_hex = item.get("instruction_bytes_hex", "")
        length = item.get("length_bytes")
        if (item.get("instruction_bytes_status") != "complete"
                or item.get("instruction_bytes_read") != length
                or not isinstance(length, int) or len(raw_hex) != length * 2):
            raise ValueError(f"{side} +0x150 gate instruction bytes incomplete at {address}")
        out.append({"address": address, "text": expected_text,
                    "length_bytes": length, "instruction_bytes_hex": raw_hex})
    return out


def _validate_plus150_references(side: str, references: list[dict], base_va: int) -> list[dict[str, Any]]:
    spec = _PLUS150_GATE_SPECS[side]
    out = []
    for offset in (0, 1, 2):
        matches = [item for item in references if item.get("offset_from_span_base") == offset]
        if len(matches) != 1:
            raise ValueError(f"{side} +0x150 offset +{offset} must have one captured reference")
        item = matches[0]
        expected_target = base_va + offset
        if (_hex_int(item.get("target", "0")) != expected_target
                or item.get("from", "").lower() != spec["ref_sites"][offset]
                or item.get("parse_status") != "parsed_instruction_operand"):
            raise ValueError(f"{side} +0x150 reference identity mismatch at offset +{offset}")
        text = item.get("instruction", "")
        effective_text_address = f"0x{expected_target:x}"
        decoded_scalars = {int(value.get("unsigned_value")) for value in item.get("decoded_operand_objects", [])
                           if value.get("class", "").endswith(".Scalar") and value.get("unsigned_value") is not None}
        if (4 not in decoded_scalars or expected_target not in decoded_scalars
                or f"[EAX*0x4 + {effective_text_address}]" not in text):
            raise ValueError(f"{side} +0x150 reference does not decode expected SIB scale/base at +{offset}")
        expected_width = 4 if offset == 2 else 1
        if expected_width == 1:
            if not text.startswith("CMP byte ptr ") or not text.endswith(",0x0"):
                raise ValueError(f"{side} +0x150 offset +{offset} is not a byte zero-gate read")
        elif not text.startswith("MOV ECX,dword ptr "):
            raise ValueError(f"{side} +0x150 offset +2 is not a DWORD read into ECX")
        bytes_hex = item.get("instruction_bytes_hex", "")
        if bytes_hex.lower() != spec["ref_bytes"][offset]:
            raise ValueError(f"{side} +0x150 reference instruction bytes differ at +{offset}")
        out.append({"target": item["target"], "offset_from_span_base": offset,
                    "from": item["from"], "containing_function_entry": item.get("containing_function_entry"),
                    "instruction": text, "instruction_bytes_hex": bytes_hex,
                    "instruction_length_bytes": len(bytes_hex) // 2,
                    "access_width_bytes": expected_width, "decoded_index_scale": 4,
                    "decoded_table_base": spec["base"]})
    return out


def _load_plus150_side(capture_root: Path, side: str, expected_program: str) -> dict[str, Any]:
    folder, prefix = (("cmbs", "source") if side == "source" else ("cmsf2", "host"))
    task_dir = capture_root / folder / "tasks"
    table_path = task_dir / f"{prefix}-primary-plus150-observed-candidate-windows.json"
    refs_path = task_dir / f"{prefix}-primary-plus150-window-refs.json"
    cfg_path = task_dir / f"{prefix}-primary-plus150-gated-consumer.json"
    table, refs, cfg = (json.loads(path.read_text(encoding="utf-8")) for path in (table_path, refs_path, cfg_path))
    if any(doc.get("status") != "captured" for doc in (table, refs, cfg)):
        raise ValueError(f"{side} +0x150 capture is incomplete")
    if any(doc.get("program") != expected_program for doc in (table, refs, cfg)):
        raise ValueError(f"{side} +0x150 capture program mismatch")
    geometry = table.get("geometry", {})
    if (geometry.get("physical_origin_va") is not None or geometry.get("stride_bytes") != 12
            or geometry.get("count_is_capacity") is not False
            or table.get("completeness") != "complete"):
        raise ValueError(f"{side} +0x150 geometry is outside the accepted consumer-window scope")
    rows = table.get("rows", [])
    base_va = _hex_int(geometry["consumer_base_va"])
    if [row.get("index") for row in rows] != [0, 1, 2, 3]:
        raise ValueError(f"{side} +0x150 windows must be exactly consumer indices 0..3")
    windows: dict[int, dict[str, Any]] = {}
    for row in rows:
        index = row["index"]
        expected_address = base_va + index * 12
        if (_hex_int(row.get("consumer_row_va", "0")) != expected_address
                or row.get("physical_row_candidate_va") is not None):
            raise ValueError(f"{side} +0x150 index {index} does not follow consumer_base + index*12")
        candidates = row.get("windows", [])
        if (len(candidates) != 1 or candidates[0].get("status") != "captured"
                or candidates[0].get("read_length_bytes") != 12):
            raise ValueError(f"{side} +0x150 index {row['index']} lacks an exact 12-byte view")
        raw = bytes.fromhex(candidates[0].get("raw_hex", ""))
        if len(raw) != 12 or candidates[0].get("bytes_read") != 12:
            raise ValueError(f"{side} +0x150 index {row['index']} did not return 12 exact bytes")
        if _hex_int(candidates[0].get("address", "0")) != expected_address:
            raise ValueError(f"{side} +0x150 index {index} window address differs from consumer row")
        windows[index] = {**candidates[0], "raw": raw}
    refs_section = refs.get("references", {})
    ref_items = refs_section.get("items", [])
    if (refs_section.get("base", "").lower() != geometry.get("consumer_base_va", "").lower()
            or refs_section.get("span_bytes") != 48 or len(ref_items) != 3
            or refs_section.get("reference_count_captured") != 3
            or refs_section.get("unparsed_operand_count") != 0
            or refs_section.get("references_capped") is not False
            or {item.get("offset_from_span_base") for item in ref_items} != {0, 1, 2}
            or any(item.get("parse_status") != "parsed_instruction_operand" for item in ref_items)):
        raise ValueError(f"{side} +0x150 refs do not exactly cover offsets +0/+1/+2")
    cfg_data = cfg.get("listing_cfg", {})
    if cfg_data.get("traversal_truncated") is not False or cfg_data.get("global_stop_reason") != "worklist_exhausted":
        raise ValueError(f"{side} +0x150 bounded CFG is incomplete")
    gate_listing = _validate_gate_listing(side, cfg_data)
    validated_refs = _validate_plus150_references(side, ref_items, base_va)
    if (validated_refs[0]["from"] != gate_listing[-1]["address"]
            or validated_refs[0]["instruction"] != gate_listing[-1]["text"]
            or validated_refs[0]["instruction_bytes_hex"] != gate_listing[-1]["instruction_bytes_hex"]):
        raise ValueError(f"{side} table +0 reference is not the final instruction in the captured gate path")
    return {"program": expected_program, "table_path": table_path, "refs_path": refs_path,
            "cfg_path": cfg_path, "geometry": geometry, "windows": windows,
            "refs": ref_items, "validated_refs": validated_refs, "gate_listing": gate_listing,
            "receiver_register": _PLUS150_GATE_SPECS[side]["receiver_register"],
            "receiver_setup": _PLUS150_GATE_SPECS[side]["receiver_setup"], "cfg": cfg_data}


def _primary_plus150_projection(primary: dict, source_native: dict, target_native: dict,
                                capture_root: Path, source_program: str,
                                target_program: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    src = _load_plus150_side(capture_root, "source", source_program)
    dst = _load_plus150_side(capture_root, "target", target_program)
    if src["geometry"]["consumer_base_va"].lower() != "00a9b90e" or dst["geometry"]["consumer_base_va"].lower() != "00a86ece":
        raise ValueError("unexpected +0x150 consumer-view bases")
    primary_rule = primary["rules"][0]
    src_rows = primary_rule["source"]["rows"]
    dst_rows = primary_rule["target"]["rows"]
    src_scan = source_native.get("primary_native_key_reader_rows", {})
    dst_scan = target_native.get("primary_native_key_reader_rows", {})
    src_entries, dst_entries = src_scan.get("entries", []), dst_scan.get("entries", [])
    if (source_native.get("program") != source_program or target_native.get("program") != target_program
            or len(src_rows) != len(src_entries) or len(dst_rows) != len(dst_entries)):
        raise ValueError("native primary scans do not align with existing primary evidence")
    for scan, side in ((src_scan, "source"), (dst_scan, "target")):
        if scan.get("native_table_index_domain_only") is not True:
            raise ValueError(f"{side} native primary scan is not marked as index-domain evidence")

    observed_indices = {0, 1, 2, 3}
    compatible_indices = {
        index for index in observed_indices
        if src["windows"][index]["raw"][:6] == dst["windows"][index]["raw"][:6]
    }
    source_use_counts = {i: 0 for i in observed_indices}
    target_use_counts = {i: 0 for i in observed_indices}
    projections = []
    for evidence_row, native_row in zip(src_rows, src_entries):
        raw = bytes.fromhex(native_row["raw_hex"])
        if len(raw) != native_row.get("read_length_bytes") or len(raw) <= 0x153:
            raise ValueError(f"source primary index {native_row.get('index')} lacks a full row")
        if (evidence_row.get("native_row_index") != native_row.get("index")
                or _hex_int(evidence_row["physical_row_address"]) != _hex_int(native_row["address"])
                or evidence_row.get("physical_row_stride_bytes") != src_scan.get("row_stride_bytes")):
            raise ValueError("source primary row coordinate mismatch")
        value = int.from_bytes(raw[0x150:0x154], "little", signed=False)
        projected = value if value in compatible_indices else None
        if projected is not None:
            source_use_counts[projected] += 1
        field = {
            "source_offset_bytes": 0x150, "target_offset_bytes": 0x150, "width_bytes": 4,
            "source_value_u32": value, "target_value_u32": projected,
            "source_raw_hex": raw[0x150:0x154].hex(),
            "status": ("scoped_consumer_index_reuse" if projected is not None
                       else "unmapped_consumer_projection_differs" if value in observed_indices
                       else "unmapped_outside_captured_index_domain"),
            "consumer_scope": "primary +0x150 DWORD indexes a separately captured 12-byte consumer view; only its direct +0/+1/+2 reads are projected",
        }
        projections.append({
            "source_primary_index": native_row["index"],
            "source_primary_key": evidence_row["reader_key"],
            "source_primary_stage": "static_image_capture_not_reconstructed_native_initialization",
            "target_field_stage": "planned_host_field_bytes_not_applied",
            "target_primary_index": None, "fields": [field],
            "host_field_write_intents": ([{"offset_bytes": 0x150, "raw_hex": projected.to_bytes(4, "little").hex()}]
                                          if projected is not None else []),
            "complete_host_primary_record": False, "runtime_ready": False,
        })
    for evidence_row, native_row in zip(dst_rows, dst_entries):
        raw = bytes.fromhex(native_row["raw_hex"])
        if len(raw) != native_row.get("read_length_bytes") or len(raw) <= 0x153:
            raise ValueError(f"host primary index {native_row.get('index')} lacks a full row")
        if (evidence_row.get("native_row_index") != native_row.get("index")
                or _hex_int(evidence_row["physical_row_address"]) != _hex_int(native_row["address"])
                or evidence_row.get("physical_row_stride_bytes") != dst_scan.get("row_stride_bytes")):
            raise ValueError("host primary row coordinate mismatch")
        index = int.from_bytes(raw[0x150:0x154], "little", signed=False)
        if index in target_use_counts:
            target_use_counts[index] += 1

    side_rows = []
    for index in sorted(observed_indices):
        source_window, target_window = src["windows"][index], dst["windows"][index]
        sraw, traw = source_window["raw"], target_window["raw"]
        source_row_va = _hex_int(src["geometry"]["consumer_base_va"]) + index * 12
        target_row_va = _hex_int(dst["geometry"]["consumer_base_va"]) + index * 12
        if (_hex_int(source_window["address"]) != source_row_va
                or _hex_int(target_window["address"]) != target_row_va):
            raise ValueError(f"+0x150 consumer index {index} window does not match base + index*12")
        side_rows.append({
            "source_consumer_index": index, "target_consumer_index": index,
            "source_consumer_window_address": f"{source_row_va:08x}",
            "target_consumer_window_address": f"{target_row_va:08x}",
            "consumer_window_coordinate_kind": "indexed_consumer_view_not_verified_physical_record",
            "status": "scoped_same_index_consumer_projection" if sraw[:6] == traw[:6] else "unmapped_consumer_projection_differs",
            "source_primary_rows_observing_index": source_use_counts[index],
            "host_primary_rows_observing_index": target_use_counts[index],
            "host_primary_index_observed": target_use_counts[index] > 0,
            "source_window": {"address": source_window["address"], "read_length_bytes": 12,
                              "raw_hex": sraw.hex(), "capture_ref": f"{_capture_ref(src['table_path'])}#/rows/{index}/windows/0"},
            "target_window": {"address": target_window["address"], "read_length_bytes": 12,
                              "raw_hex": traw.hex(), "capture_ref": f"{_capture_ref(dst['table_path'])}#/rows/{index}/windows/0"},
            "consumer_read_projection": {
                "read_offsets_and_widths": [{"offset_bytes": 0, "width_bytes": 1},
                                             {"offset_bytes": 1, "width_bytes": 1},
                                             {"offset_bytes": 2, "width_bytes": 4}],
                "source_raw_hex": sraw[:6].hex(), "target_raw_hex": traw[:6].hex(),
                "matches": sraw[:6] == traw[:6],
            },
            "opaque_unprojected_tail": {"offset_bytes": 6, "width_bytes": 6,
                                        "source_raw_hex": sraw[6:].hex(), "target_raw_hex": traw[6:].hex(),
                                        "reason": "no captured direct reference within the bounded 48-byte span; retained only as raw evidence"},
        })
    cfg_scope = {}
    for side, capture in (("source", src), ("target", dst)):
        cfg = capture["cfg"]
        cfg_scope[side] = {"capture_ref": f"{_capture_ref(capture['cfg_path'])}#/listing_cfg",
                           "entry_address": cfg.get("entry_address"), "blocks_captured": cfg.get("blocks_captured"),
                           "instructions_captured": cfg.get("instructions_captured"),
                           "stop_reason": cfg.get("global_stop_reason"), "truncated": cfg.get("traversal_truncated")}
    side_table = {
        "primary_field_offset_bytes": 0x150, "primary_field_width_bytes": 4,
        "consumer_index_domain": [0, 1, 2, 3],
        "mapping_scope": "bounded same-index projection of direct consumer reads only; not full 12-byte record equivalence",
        "source_consumer_base_va": src["geometry"]["consumer_base_va"],
        "target_consumer_base_va": dst["geometry"]["consumer_base_va"],
        "stride_bytes": 12, "physical_origin_known": False, "capacity_known": False,
        "source_reference_offsets": sorted({item["offset_from_span_base"] for item in src["refs"]}),
        "target_reference_offsets": sorted({item["offset_from_span_base"] for item in dst["refs"]}),
        "source_direct_reference_sites": src["validated_refs"],
        "target_direct_reference_sites": dst["validated_refs"],
        "index_address_calculation": {
            "source": {
                "table_base": "00a9b90e", "stride_bytes": 12,
                "ordered_listing_evidence": src["gate_listing"],
                "scale_evidence": src["validated_refs"][0],
                "derivation": "LEA EAX,[EAX+EAX*2] forms index*3; the decoded memory operand uses SIB scale 4, yielding index*12.",
            },
            "target": {
                "table_base": "00a86ece", "stride_bytes": 12,
                "ordered_listing_evidence": dst["gate_listing"],
                "scale_evidence": dst["validated_refs"][0],
                "derivation": "LEA EAX,[EAX+EAX*2] forms index*3; the decoded memory operand uses SIB scale 4, yielding index*12.",
            },
            "scope": "direct indexed address calculation only; no table capacity inferred",
        },
        "receiver_and_gate_evidence": {
            "source": {"entry": src["cfg"]["entry_address"], "receiver_register": src["receiver_register"],
                       "receiver_setup": src["receiver_setup"], "ordered_listing": src["gate_listing"],
                       "capture_ref": f"{_capture_ref(src['cfg_path'])}#/listing_cfg"},
            "target": {"entry": dst["cfg"]["entry_address"], "receiver_register": dst["receiver_register"],
                       "receiver_setup": dst["receiver_setup"], "ordered_listing": dst["gate_listing"],
                       "capture_ref": f"{_capture_ref(dst['cfg_path'])}#/listing_cfg"},
            "scope": "entry-to-first indexed byte gate only; bounded CFGs are not claimed equivalent after this gate",
        },
        "source_cfg_scope": cfg_scope["source"], "target_cfg_scope": cfg_scope["target"],
        "rows": side_rows,
        "all_projected_consumer_bytes_match": all(row["consumer_read_projection"]["matches"] for row in side_rows),
        "limits": [
            "Source and host bounded CFGs diverge after the side-table gate. Source 005BE30D..005BE334 has an extra return path checking primary-row +0x28 and Ammo-row +0x18 thresholds; no corresponding host branch is captured, so no post-gate formula/output equivalence is claimed.",
            "Both CFG captures retain an unresolved indirect call at vtable offset +0x100; no behavior equivalence is inferred across it.",
            "Host index 1 has an exact captured consumer window and no observed exclusion, but no captured host primary row uses index 1.",
            "Only consumer indices 0..3 are captured; table capacity and physical origin remain unknown.",
            "The primary +0x150 field is a 4-byte index. Side-table bytes +0..+5 are a separate consumer view; bytes +6..+B remain opaque and unwritten.",
        ],
        "runtime_ready": False,
    }
    return projections, side_table


def _sound_private_identity(document: dict | None) -> dict[int, dict]:
    """Map source resource ids to the AIO private sound definition they own.

    The document is build_resource_manifest.py's sound section (or its
    sound_export.json); both carry definitions[] with source_resource_id,
    private_definition_name and private_definition_id.
    """
    if not document:
        return {}
    if document.get("schema") not in ("aio.sound-private-identity.v1",
                                      "aio.sound-definition-file-bindings.v1"):
        nested = document.get("sound_binding")
        if isinstance(nested, dict) and nested.get("schema") == "aio.sound-private-identity.v1":
            document = nested
        elif document.get("schema") == "aio.primary-resource-field-bindings.v1":
            nested = document.get("sound_binding")
            if isinstance(nested, dict):
                document = nested
    if document.get("schema") != "aio.sound-private-identity.v1":
        raise ValueError("sound private identity document has an unexpected schema")
    mapping: dict[int, dict] = {}
    for definition in document.get("definitions") or []:
        if not isinstance(definition, dict):
            continue
        source_id = definition.get("source_resource_id")
        private_id = definition.get("private_definition_id")
        if source_id is None or private_id is None:
            continue
        mapping[int(source_id)] = {
            "private_definition_id": int(private_id),
            "private_definition_name": definition.get("private_definition_name"),
            "variant_mode": definition.get("variant_mode"),
        }
    return mapping


def _scoped_source_closure(primary_rule: dict, rule: dict,
                           scope_source_primary_rows: set[int] | None
                           ) -> tuple[list[dict], set[int]]:
    """Source rows and referenced resource ids for one requirement scope.

    Without a scope the whole captured rule is used (the title-wide behaviour
    the converter always had).  With a scope only the named source primary rows
    contribute their +0x154/+0x158 values, and the native wrapper branches are
    followed from those values: a branch base that is in the set contributes its
    own argument-class results, and a result that is itself a branch base is
    followed too.  A branch whose base no run row references is not pulled in by
    a scope, so the requirement stays the run's own demand.
    """
    rows = primary_rule["source"]["rows"]
    if scope_source_primary_rows is not None:
        wanted = set(scope_source_primary_rows)
        rows = [row for row in rows if row.get("native_row_index") in wanted]
        missing = sorted(wanted - {row.get("native_row_index") for row in rows})
        if missing:
            raise ValueError(
                f"scope names source primary rows the captured evidence does not carry: {missing}")
    needed = {field["value_u32"] for row in rows
              for field in row["field_projection"].values() if field["value_u32"] != 0}
    branches = rule["source"]["wrapper_cases"]
    if scope_source_primary_rows is None:
        # The captured wrapper can be entered from any captured row, so every
        # branch base and result is part of the title-wide requirement.
        for value, cases in branches.items():
            needed.add(int(value))
            needed.update(cases.values())
    else:
        grew = True
        while grew:
            grew = False
            for value, cases in branches.items():
                base = int(value)
                if base not in needed:
                    continue
                for result in (base, *cases.values()):
                    result = int(result)
                    if result not in needed:
                        needed.add(result)
                        grew = True
    return rows, needed


def _mortar_sound_references(document: dict) -> list[dict[str, Any]]:
    """Name the required class-3 mortar profile's +0xE8 sound definition.

    ``aio.cmx2.mortar-ammo-demands.v1`` carries the exact source profile's
    ``source_sound_id`` (the +0xE8 field of the source class-3 row) for every
    profile this run actually requires, so this is the same requirement side as
    the smallarm rows: the AIO private id is derived later from
    ``source_resource_id`` and is never carried here.  A zero is the captured
    gate literal and contributes nothing.
    """
    if document.get("schema") != "aio.cmx2.mortar-ammo-demands.v1":
        raise ValueError(
            "mortar sound references need aio.cmx2.mortar-ammo-demands.v1")
    profiles = document.get("profiles")
    if not isinstance(profiles, list):
        raise ValueError(
            "mortar sound references need profiles[] as an array; a document without it "
            "would silently contribute no requirement")
    required = {
        int(value) for value in document.get("required_profile_ids") or []
        if isinstance(value, int) and not isinstance(value, bool)}
    references: list[dict[str, Any]] = []
    for position, profile in enumerate(profiles):
        if not isinstance(profile, dict):
            raise ValueError(
                f"mortar sound reference profile {position} is not an object")
        profile_id = profile.get("source_profile_id")
        if isinstance(profile_id, bool) or not isinstance(profile_id, int):
            raise ValueError(
                f"mortar sound reference profile {position} has no integer "
                "source_profile_id")
        if required and profile_id not in required:
            continue
        value = profile.get("source_sound_id")
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(
                f"mortar sound reference profile {profile_id} carries a non-integer "
                f"source_sound_id {value!r}")
        if value <= 0:
            continue
        references.append({
            "kind": "mortar_profile",
            "value_u32": value,
            "source_profile_id": profile_id,
            "field": "source_sound_id",
            "row_offset_bytes": 0xE8,
        })
    return references


def _class5_pool_sound_references(document: dict) -> list[dict[str, Any]]:
    """Name the demanded class-5 pool rows' source ``+0x28`` sound definitions.

    The early ``--demand-only`` class-5 producer writes one entry per unique
    source pool row whose ``+0x28`` is nonzero, straight from the source row, so
    this is the requirement side and never the converted row (the converter
    refuses a source id it cannot resolve to a native host row, so a requirement
    taken from its output would only appear after that refusal).
    """
    if document.get("schema") != "aio.grenade_asset_demand.v1":
        raise ValueError("class-5 sound references need aio.grenade_asset_demand.v1")
    references_in = document.get("class5_sound_references")
    if not isinstance(references_in, list):
        raise ValueError(
            "class-5 sound references need class5_sound_references[] as an array; a "
            "document without it would silently contribute no requirement")
    references: list[dict[str, Any]] = []
    for position, entry in enumerate(references_in):
        if not isinstance(entry, dict):
            raise ValueError(
                f"class-5 sound reference {position} is not an object")
        pool_index = entry.get("source_pool_index")
        value = entry.get("source_sound_id")
        if isinstance(pool_index, bool) or not isinstance(pool_index, int):
            raise ValueError(
                f"class-5 sound reference {position} has no integer source_pool_index")
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(
                f"class-5 sound reference pool {pool_index} has no integer "
                f"source_sound_id (got {value!r})")
        if value < 0:
            raise ValueError(
                f"class-5 sound reference pool {pool_index} carries the negative "
                f"source_sound_id {value}; only zero is the silent sentinel")
        if value == 0:
            continue
        references.append({
            "kind": "class5_pool",
            "value_u32": value,
            "source_pool_index": pool_index,
            "field": "source_sound_id",
            "row_offset_bytes": 0x28,
        })
    return references


def build_sound_requirements(primary: dict, registries: Path, rule: dict,
                             scope_source_primary_rows: set[int] | None = None,
                             smallarm_records: dict | None = None,
                             mortar_ammo_demand: dict | None = None,
                             class5_pool_demand: dict | None = None) -> dict[str, Any]:
    """Produce only the scoped ``aio.sound-definition-requirements.v1`` section.

    This is the same producer ``build_bindings`` uses for its requirement
    section; it exists as its own entry so a run can name its sound demand
    before the primary resource bindings exist (the bindings' +0x154/+0x158
    retargeting needs the private identity, and the identity needs this
    requirement).  It reads the source resource-name registry only: no host
    registry, field projection or +0x150 side table is claimed here.
    """
    if primary.get("schema") != "aio.native_primary_consumer_evidence.v1":
        raise ValueError("sound requirements need aio.native_primary_consumer_evidence.v1")
    if rule.get("schema") != "aio.primary-resource-consumer-rule.v1":
        raise ValueError("sound requirements need aio.primary-resource-consumer-rule.json")
    primary_rule = primary["rules"][0]
    spec = rule["source"]
    if primary_rule["source"]["program"] != spec["program"]:
        raise ValueError("source evidence program differs from the consumer rule")
    path = registries / "cmbs" / "tasks" / "source-packet-resource-registry.json"
    views = _resource_registry(path, spec["program"], int(spec["name_base_va"], 16),
                               spec["accepted_index_count"])
    localized: set[int] = set()
    cursor = 0
    while cursor < len(views):
        if _raw(views[cursor])[76] != 0:
            stop = cursor + rule["localization_group_step"]
            if stop > len(views):
                raise ValueError("localized name group exceeds captured native reader range")
            localized.update(range(cursor, stop))
            cursor = stop
        else:
            cursor += 1
    rows, needed = _scoped_source_closure(primary_rule, rule, scope_source_primary_rows)
    return _sound_definition_requirements(
        views, localized, needed, {"source": {**primary_rule["source"], "rows": rows}},
        rule, _capture_ref(path), scope_source_primary_rows,
        (_smallarm_sound_references(smallarm_records) if smallarm_records else [])
        + (_mortar_sound_references(mortar_ammo_demand) if mortar_ammo_demand else [])
        + (_class5_pool_sound_references(class5_pool_demand)
           if class5_pool_demand else []))


def build_bindings(primary: dict, registries: Path, rule: dict, source_native: dict,
                   target_native: dict, plus150_capture_root: Path,
                   sound_private_document: dict | None = None,
                   scope_source_primary_rows: set[int] | None = None,
                   smallarm_records: dict | None = None) -> dict[str, Any]:
    if (primary.get("schema") != "aio.native_primary_consumer_evidence.v1"
            or rule.get("schema") != "aio.primary-resource-consumer-rule.v1"
            or rule.get("native_consumer_payload_bytes") != 80
            or rule.get("localization_flag_offset") != 76
            or rule.get("eligible_localization_flag_value") != 0
            or rule.get("localization_group_step") != 17
            or rule.get("generated_names_after_localization_header") != 16
            or rule.get("wrapper_argument_partition") != ["arg_le_1", "arg_eq_2", "arg_gt_2"]):
        raise ValueError("unsupported primary resource consumer inputs")
    primary_rule = primary["rules"][0]
    views = {}
    localized_indices = {}
    registry_captures = {}
    for side, folder, prefix in (("source", "cmbs", "source"), ("target", "cmsf2", "host")):
        spec = rule[side]
        if primary_rule[side]["program"] != spec["program"]:
            raise ValueError(f"{side} evidence program differs from consumer rule")
        path = registries / folder / "tasks" / f"{prefix}-packet-resource-registry.json"
        registry_captures[side] = _capture_ref(path)
        views[side] = _resource_registry(path, spec["program"], int(spec["name_base_va"], 16),
                                         spec["accepted_index_count"])
        localized_indices[side] = set()
        cursor = 0
        while cursor < len(views[side]):
            if _raw(views[side][cursor])[76] != 0:
                stop = cursor + rule["localization_group_step"]
                if stop > len(views[side]):
                    raise ValueError("localized name group exceeds captured native reader range")
                localized_indices[side].update(range(cursor, stop))
                cursor = stop
            else:
                cursor += 1
    target_by_payload: dict[bytes, list[int]] = {}
    for resource_id, row in views["target"].items():
        raw = _raw(row)
        if row["name_key_hex"] and resource_id not in localized_indices["target"]:
            target_by_payload.setdefault(raw[:80], []).append(resource_id)

    needed = {field["value_u32"] for row in primary_rule["source"]["rows"]
              for field in row["field_projection"].values() if field["value_u32"] != 0}
    # These additional resources come from explicit native wrapper branches,
    # not from assuming that every branch is selected by the captured units.
    for value, cases in rule["source"]["wrapper_cases"].items():
        needed.add(int(value))
        needed.update(cases.values())
    # The requirement section may be narrower than the whole captured domain
    # when the caller names the run's own primary rows; the resource bindings
    # below stay the captured-domain translation they always were.
    requirement_rows, requirement_needed = _scoped_source_closure(
        primary_rule, rule, scope_source_primary_rows)
    sound_requirements = _sound_definition_requirements(
        views["source"], localized_indices["source"], requirement_needed,
        {"source": {**primary_rule["source"], "rows": requirement_rows}}, rule,
        registry_captures["source"], scope_source_primary_rows,
        _smallarm_sound_references(smallarm_records) if smallarm_records else None)
    sound_private = _sound_private_identity(sound_private_document)
    bindings, unresolved, identity_map = [], [], {}
    for source_id in sorted(needed):
        source = views["source"].get(source_id)
        raw = _raw(source) if source else b""
        matches = (target_by_payload.get(raw[:80], [])
                   if source and source["name_key_hex"] and source_id not in localized_indices["source"] else [])
        if len(matches) != 1:
            unresolved.append({"source_resource_id": source_id, "host_candidates": matches,
                               "reason": "requires_one_exact_nonlocalized_consumer_payload"})
            continue
        target_id = matches[0]
        target = views["target"][target_id]
        identity_map[str(source_id)] = target_id
        bindings.append({
            "source_resource_id": source_id, "target_resource_id": target_id,
            "name_key_display": source["name_key_display"], "name_key_hex": source["name_key_hex"],
            "source_consumer_window_ref": source["capture_ref"],
            "target_consumer_window_ref": target["capture_ref"],
            "known_consumer_payload_raw_hex": raw[:80].hex(),
            "source_unclassified_window_tail_hex": raw[80:].hex(),
            "target_unclassified_window_tail_hex": _raw(target)[80:].hex(),
            "status": "scoped_native_resource_reuse", "scope": rule["mapping_scope"],
        })

    def mapped(value: int) -> int | None:
        # Zero is a shared helper gate, not a resource identity-map entry.
        if value == 0:
            return 0
        private = sound_private.get(int(value))
        if private is not None:
            return private["private_definition_id"]
        return identity_map.get(str(value))

    def private_base(value: int) -> int | None:
        detail = sound_private.get(int(value))
        return None if detail is None else detail["private_definition_id"]

    def host_variant(base: int, argument: str) -> int:
        """Wrapper result in the host's own wrapper table, or the private id.

        A private definition has no entry in the captured host wrapper cases;
        its wrapper behaviour is the AIO module's, which leaves the id
        unchanged for the first output.  The private domain is therefore
        compared inside the private table, not against host cases.
        """
        if private_base(base) is not None:
            return private_base(base)
        return _variant(base, argument, rule["target"]["wrapper_cases"])

    wrapper_variant_correspondence = []
    for source_base in rule["source"]["wrapper_cases"]:
        source_base = int(source_base)
        target_base = mapped(source_base)
        for argument in rule["wrapper_argument_partition"]:
            source_result = _variant(source_base, argument, rule["source"]["wrapper_cases"])
            target_result = host_variant(target_base, argument) if target_base is not None else None
            translated_result = mapped(source_result)
            wrapper_variant_correspondence.append({
                "source_base_resource": source_base, "target_base_resource": target_base,
                "argument_class": argument, "source_result": source_result,
                "translated_source_result": translated_result, "host_result": target_result,
                "agrees": translated_result is not None and translated_result == target_result,
            })

    projections = []
    for source_row in primary_rule["source"]["rows"]:
        fields, writes = [], []
        for field in source_row["field_projection"].values():
            offset, value = field["row_offset_bytes"], field["value_u32"]
            if offset not in (0x154, 0x158):
                raise ValueError("unexpected primary consumer field")
            target_value = mapped(value)
            commutation = []
            if offset == 0x154 and target_value is not None:
                for argument in rule["wrapper_argument_partition"]:
                    source_result = _variant(value, argument, rule["source"]["wrapper_cases"])
                    target_result = host_variant(target_value, argument)
                    translated_result = mapped(source_result)
                    commutation.append({"argument_class": argument, "source_result": source_result,
                                        "translated_source_result": translated_result,
                                        "host_result": target_result,
                                        "agrees": translated_result is not None and translated_result == target_result})
                if not all(row["agrees"] for row in commutation):
                    target_value = None
            private_target = sound_private.get(int(value)) if value != 0 else None
            if value == 0:
                status = "verified_zero_gate_literal"
            elif private_target is not None:
                status = "aio_private_sound_definition"
            else:
                status = "scoped_native_resource_reuse"
            if target_value is None:
                status = "unmapped"
            entry = {"source_offset_bytes": offset, "target_offset_bytes": offset,
                     "source_value_u32": value, "target_value_u32": target_value,
                     "source_raw_hex": field["raw_hex"], "status": status,
                     "wrapper_commutation": commutation,
                     "consumer_scope": "getter dispatch conditional; wrapper first-output variants or direct state/second-output use"}
            if private_target is not None:
                entry["private_definition_name"] = private_target["private_definition_name"]
                entry["private_definition_id"] = private_target["private_definition_id"]
            fields.append(entry)
            if target_value is not None:
                writes.append({"offset_bytes": offset, "raw_hex": target_value.to_bytes(4, "little").hex()})
        projections.append({"source_primary_index": source_row["native_row_index"],
                            "source_primary_key": source_row["reader_key"],
                            "source_primary_stage": "static_image_capture_not_reconstructed_native_initialization",
                            "target_field_stage": "planned_host_field_bytes_not_applied",
                            "target_primary_index": None, "fields": fields,
                            "host_field_write_intents": writes,
                            "complete_host_primary_record": False, "runtime_ready": False})
    plus150_projections, plus150_side_table = _primary_plus150_projection(
        primary, source_native, target_native, plus150_capture_root,
        primary_rule["source"]["program"], primary_rule["target"]["program"])
    if len(plus150_projections) != len(projections):
        raise ValueError("+0x150 projection row count differs from existing primary projection")
    plus150_by_index = {row["source_primary_index"]: row for row in plus150_projections}
    for row in projections:
        extra = plus150_by_index.get(row["source_primary_index"])
        if extra is None:
            raise ValueError("missing +0x150 projection for source primary row")
        row["fields"].extend(extra["fields"])
        row["host_field_write_intents"].extend(extra["host_field_write_intents"])
    flat = [field for row in projections for field in row["fields"]]
    return {
        "schema": "aio.primary-resource-field-bindings.v1", "source_title": "CMBS", "target_title": "CMSF2",
        "resource_identity_domain": "native resource-name table index, not primary weapon ID or Ammo ID",
        "consumer_rule": rule, "resource_reuse_map": identity_map, "resource_bindings": bindings,
        "sound_private_identity": [
            {"source_resource_id": source_id, **detail}
            for source_id, detail in sorted(sound_private.items())],
        "wrapper_variant_correspondence": wrapper_variant_correspondence,
        "sound_definition_requirements": sound_requirements,
        "primary_0x150_side_table_projection": plus150_side_table,
        "excluded_localized_static_indices": {side: sorted(indices) for side, indices in localized_indices.items()},
        "unresolved_resources": unresolved, "primary_field_projections": projections,
        "runtime_ready": False, "complete_host_primary_records_emitted": 0,
        "summary": {"source_primary_rows": len(projections), "scoped_resource_bindings": len(bindings),
                    "resource_dependencies_unresolved": len(unresolved),
                    "fields_resolved": sum(f["target_value_u32"] is not None for f in flat),
                    "fields_unresolved": sum(f["target_value_u32"] is None for f in flat),
                    "zero_gate_literals": sum(f["status"] == "verified_zero_gate_literal" for f in flat),
                    "primary_0x150_fields_resolved": sum(f["source_offset_bytes"] == 0x150 and f["target_value_u32"] is not None for f in flat),
                    "primary_0x150_fields_unresolved": sum(f["source_offset_bytes"] == 0x150 and f["target_value_u32"] is None for f in flat),
                    "primary_0x150_consumer_indices": len(plus150_side_table["rows"]),
                    "sound_definitions_required": sound_requirements["summary"]["definitions"],
                    "sound_definition_names_resolved": sound_requirements["summary"]["resolved_definition_names"],
                    "sound_requirement_zero_gate_literals": sound_requirements["summary"]["zero_gate_literals"],
                    "sound_private_definitions": len(sound_private),
                    "sound_private_fields": sum(
                        1 for f in flat if f["status"] == "aio_private_sound_definition")},
        "limits": [
            "Only the declared native consumer payload is compared; the trailing captured DWORD is unclassified and never copied.",
            "A name-base consumer window is not a verified physical record origin.",
            "Non-sound resource bindings select host-native samples/variants, not byte-identical CMBS assets.",
            "Sound-definition fields target the AIO private definition ids when a sound-private-identity document is supplied; the host rows are untouched.",
            "Sound-definition requirements name the playable definitions only; exact .wav variant files and their host byte identity are bound separately from the source archive index.",
            "Native localization headers advance by 17 and rewrite the following 16 names; their whole groups are excluded, including child rows whose own flag is zero.",
            "Sparse field write intents do not assign a primary identity or make a complete host record/runtime unit.",
            "Primary startup inheritance/normalization is not reconstructed here; these are translations of the captured raw fields, not proved runtime effective values.",
            "The primary +0x150 DWORD is translated only for captured indices 0..3; the separate 12-byte consumer view is projected only at +0/+1/+2, without claiming post-gate behavior or copying the opaque tail.",
        ],
    }


def _scope_rows(argument: str | None, *, allow_empty: bool = False) -> set[int] | None:
    """Parse ``--scope-source-primary-rows``: comma ids, ``@json`` list, or a document.

    A document is any JSON object carrying ``required_source_primary_rows``
    (the primary producer's demand), ``rows`` or ``source_primary_rows``; a bare
    array is a list of row indices.  Nothing is hand-selecting: the caller
    passes the run's own typed scope document.

    ``allow_empty`` lets a requirement-only run with an explicitly supplied
    class-3/class-5 demand document declare that it reaches no source primary
    row: the empty list is then the run's real scope and returns an empty set.
    It never falls back to the whole captured table, and every other case (no
    argument, a malformed document, or the normal primary/bindings runs) keeps
    refusing an empty scope.
    """
    if argument is None:
        return None
    text = argument.strip()
    if text.startswith("@"):
        document = json.loads(Path(text[1:]).read_text(encoding="utf-8-sig"))
    elif Path(text).is_file():
        document = json.loads(Path(text).read_text(encoding="utf-8-sig"))
    else:
        document = None
    values: Any = document
    if isinstance(document, dict):
        # First key *present* wins, so an explicit empty array is the scope it
        # says it is instead of falling through to another key or to the path
        # text (which would be parsed as one row index).
        values = None
        for key in ("required_source_primary_rows", "rows", "source_primary_rows"):
            if key in document and document[key] is not None:
                values = document[key]
                break
    if values is None:
        values = text.split(",")
    if not isinstance(values, list):
        raise ValueError("sound requirement scope is not a row list")
    rows: set[int] = set()
    for value in values:
        if isinstance(value, bool):
            raise ValueError(f"sound requirement scope row is not an integer: {value!r}")
        if isinstance(value, int):
            rows.add(value)
            continue
        if isinstance(value, dict):
            index = value.get("source_primary_index", value.get("native_row_index"))
            if not isinstance(index, int):
                raise ValueError(f"sound requirement scope row has no index: {value!r}")
            rows.add(index)
            continue
        rows.add(int(str(value), 0))
    if not rows and not allow_empty:
        raise ValueError("sound requirement scope carries no source primary row")
    return rows


def _registry_root_from_evidence(evidence: dict) -> Path:
    """The captured source-registry root recorded by the evidence itself.

    ``attach_resource_observations`` records the native capture reference on
    ``rules[0].source.resource_reader_view.capture_ref``; that path is the
    confirmed capture the evidence was built from, not a guessed sibling.
    """
    view = ((evidence.get("rules") or [{}])[0].get("source") or {}).get(
        "resource_reader_view") or {}
    reference = view.get("capture_ref")
    if not isinstance(reference, str) or not reference:
        raise ValueError(
            "--registry-results is required: the evidence records no "
            "source resource_reader_view.capture_ref to resolve it from")
    path = Path(reference)
    if not path.is_absolute():
        path = Path(__file__).resolve().parent.parent / path
    if not path.is_file():
        raise FileNotFoundError(f"the evidence's source registry capture is missing: {path}")
    return path.parent.parent.parent


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary-evidence", type=Path, required=True)
    parser.add_argument("--registry-results", type=Path, default=None,
                        help="captured native resource-registry results root; default is the "
                             "source capture_ref recorded in --primary-evidence")
    parser.add_argument("--consumer-rule", type=Path, required=True)
    parser.add_argument("--source-native", type=Path, default=None)
    parser.add_argument("--target-native", type=Path, default=None)
    parser.add_argument("--plus150-capture-root", type=Path, default=None)
    parser.add_argument("--sound-private-identity", type=Path, default=None,
                        help="build_resource_manifest sound section (or sound_export.json); "
                             "sound-definition fields then target the AIO private ids")
    parser.add_argument("--scope-source-primary-rows", default=None,
                        help="restrict the sound requirement to the run's own source primary "
                             "rows: comma ids, @json array, or a document carrying "
                             "required_source_primary_rows")
    parser.add_argument("--sound-requirements-only", action="store_true",
                        help="write only the scoped aio.sound-definition-requirements.v1 "
                             "section (spec: --output or --sound-requirements-out); the field "
                             "projections and +0x150 side table need the native captures")
    parser.add_argument("--sound-requirements-out", type=Path, default=None,
                        help="destination of --sound-requirements-only; defaults to --output")
    parser.add_argument("--smallarm-records", type=Path, default=None,
                        help="aio.cmx2.smallarm-records.v1 document; each source row's own "
                             "+0x040 Packet_Sound id becomes an explicit sound requirement "
                             "(referenced_by carries source_smallarm_id and row_offset_bytes "
                             "0x040). Omitted: the requirement section is unchanged")
    parser.add_argument("--mortar-ammo-demand", type=Path, default=None,
                        help="aio.cmx2.mortar-ammo-demands.v1 document; each required class-3 "
                             "profile's own source +0xE8 sound id becomes an explicit sound "
                             "requirement (referenced_by carries source_profile_id and "
                             "row_offset_bytes 0xE8). Omitted: the requirement section is "
                             "unchanged")
    parser.add_argument("--class5-pool-demand", type=Path, default=None,
                        help="aio.grenade_asset_demand.v1 document; each demanded class-5 "
                             "pool row's own source +0x28 sound id becomes an explicit sound "
                             "requirement (referenced_by carries source_pool_index and "
                             "row_offset_bytes 0x28). Omitted: the requirement section is "
                             "unchanged")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    evidence = json.loads(args.primary_evidence.read_text(encoding="utf-8-sig"))
    rule = json.loads(args.consumer_rule.read_text(encoding="utf-8-sig"))
    registries = (args.registry_results if args.registry_results is not None
                  else _registry_root_from_evidence(evidence))
    scope = _scope_rows(
        args.scope_source_primary_rows,
        allow_empty=(args.sound_requirements_only
                     and (args.mortar_ammo_demand is not None
                          or args.class5_pool_demand is not None)))
    smallarm_records = (json.loads(args.smallarm_records.read_text(encoding="utf-8-sig"))
                        if args.smallarm_records is not None else None)
    mortar_ammo_demand = (json.loads(args.mortar_ammo_demand.read_text(encoding="utf-8-sig"))
                          if args.mortar_ammo_demand is not None else None)
    class5_pool_demand = (json.loads(args.class5_pool_demand.read_text(encoding="utf-8-sig"))
                          if args.class5_pool_demand is not None else None)
    if args.sound_requirements_only:
        destination = args.sound_requirements_out or args.output
        if destination is None:
            raise SystemExit("--sound-requirements-only needs --sound-requirements-out or --output")
        result = build_sound_requirements(evidence, registries, rule, scope, smallarm_records,
                                          mortar_ammo_demand, class5_pool_demand)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")
        print(json.dumps(result["summary"], ensure_ascii=False))
        return
    missing = [name for name, value in (
        ("--source-native", args.source_native), ("--target-native", args.target_native),
        ("--plus150-capture-root", args.plus150_capture_root), ("--output", args.output))
        if value is None]
    if missing:
        raise SystemExit("full bindings also need " + ", ".join(missing)
                         + " (use --sound-requirements-only for the requirement section)")
    result = build_bindings(evidence, registries, rule,
                            json.loads(args.source_native.read_text(encoding="utf-8")),
                            json.loads(args.target_native.read_text(encoding="utf-8")),
                            args.plus150_capture_root,
                            (json.loads(args.sound_private_identity.read_text(encoding="utf-8-sig"))
                             if args.sound_private_identity else None),
                            scope,
                            smallarm_records)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], ensure_ascii=False))


if __name__ == "__main__":
    main()
