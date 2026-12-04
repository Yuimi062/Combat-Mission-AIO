#!/usr/bin/env python3
"""Compose evidenced primary field fragments without filling unknown host bytes."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _planned_preview(fragments: list[dict]) -> dict[int, int]:
    planned: dict[int, int] = {}
    for fragment in fragments:
        for offset, value in enumerate(bytes.fromhex(fragment["raw_hex"]),
                                       start=fragment["offset_bytes"]):
            planned[offset] = value
    return planned


def _plan_state(fragments: list[dict]) -> tuple[dict[int, int], dict[int, int]]:
    """Return the planned byte values and the fragment index that owns each byte."""
    planned: dict[int, int] = {}
    owners: dict[int, int] = {}
    for position, fragment in enumerate(fragments):
        for offset, value in enumerate(bytes.fromhex(fragment["raw_hex"]),
                                       start=fragment["offset_bytes"]):
            planned[offset] = value
            owners[offset] = position
    return planned, owners


def _supersede_fragment(fragments: list[dict], owners: dict[int, int],
                        conflicting: list[int], offset: int, length: int,
                        supersede: dict | None, path: Path, source_index: int) -> int | None:
    """Drop a fragment a later component explicitly supersedes.

    A supersede is only honoured when the superseded bytes are exactly one whole
    existing fragment whose component kind and byte value the new field names, so
    a later component cannot silently overwrite an unrelated plan.
    """
    if not isinstance(supersede, dict):
        return None
    kind = supersede.get("component_kind")
    previous_hex = str(supersede.get("planned_host_raw_hex") or "")
    if not kind or not previous_hex:
        return None
    positions = {owners.get(position) for position in conflicting}
    if len(positions) != 1 or None in positions:
        return None
    position = positions.pop()
    previous = fragments[position]
    if (previous.get("component_kind") != kind
            or previous["raw_hex"] != previous_hex
            or previous["offset_bytes"] != offset
            or previous["length_bytes"] != length):
        return None
    fragments.pop(position)
    return position


def compose_primary_record_plans(data_dir: Path) -> dict:
    evidence = _read(data_dir / "native_primary_consumer_evidence.json")
    rule = next(rule for rule in evidence["rules"] if rule["rule_id"] == "primary_pair_getter")
    rows = {row["native_row_index"]: {"source_primary_index": row["native_row_index"],
                                     "source_reader_key_u32": row["reader_key"]["value_u32"],
                                     "target_primary_index": None, "host_persistent_key": None, "fragments": []}
            for row in rule["source"]["rows"]}
    redundant_fragments = 0
    components = [
        ("native_primary_resource_field_bindings.json", "aio.primary-resource-field-bindings.v1", "resources"),
        ("native_primary_scalar_field_bindings.json", "aio.primary-scalar-field-bindings.v1", "scalars"),
        ("native_primary_selector_field_bindings.json", "aio.primary-selector-field-bindings.v1", "selectors"),
        ("native_primary_class_code_field_bindings.json", "aio.primary-class-code-field-bindings.v1", "class_codes"),
        ("native_primary_flag_field_bindings.json", "aio.primary-flag-field-bindings.v1", "flags"),
        ("native_primary_step_profile_bindings.json", "aio.primary-step-profile-bindings.v1", "step_profiles"),
        ("native_primary_ammo_slot_bindings.json", "aio.primary-ammo-slot-bindings.v1", "ammo_slots"),
        ("native_primary_label_field_bindings.json", "aio.primary-label-field-bindings.v1", "labels"),
        ("native_primary_model_name_field_bindings.json", "aio.primary-model-name-field-bindings.v1", "model_names"),
        ("native_primary_completion_field_bindings.json", "aio.primary-completion-field-bindings.v1", "completion"),
    ]
    for filename, schema, kind in components:
        path = data_dir / filename
        if not path.is_file():
            continue
        component = _read(path)
        if (component.get("schema") != schema or component.get("source_title") != "CMBS"
                or component.get("target_title") != "CMSF2" or component.get("runtime_ready") is not False
                or component.get("complete_host_primary_records_emitted") != 0):
            raise ValueError(f"Expected sparse, inactive primary field component: {path}")
        for index, projection in enumerate(component["primary_field_projections"]):
            if projection.get("target_primary_index") is not None:
                raise ValueError("Sparse primary composition cannot assign a host primary index")
            source_index = projection["source_primary_index"]
            if type(source_index) is not int or source_index not in rows:
                raise ValueError(f"Unknown source primary row in {path}: {source_index!r}")
            row = rows[source_index]
            source_key = (projection.get("source_primary_key", {}).get("value_u32")
                          if kind == "resources" else projection.get("source_reader_key_u32"))
            if type(source_key) is not int or source_key != row["source_reader_key_u32"]:
                raise ValueError(f"Primary component source key disagrees for row {source_index}: {path}")
            if kind == "resources":
                writes = [(field["offset_bytes"], field["raw_hex"], field)
                          for field in projection["host_field_write_intents"]]
            elif kind in ("scalars", "labels", "selectors", "class_codes", "flags", "model_names",
                          "completion"):
                writes = [(field["target_offset_bytes"], field["planned_host_raw_hex"], field)
                          for field in projection["fields"]]
            elif kind == "ammo_slots":
                writes = [(field["offset_bytes"], field["raw_hex"], field)
                          for field in projection["fields"]]
            else:
                writes = [(projection["target_offset_bytes"], projection["planned_host_raw_hex"],
                           projection)]
            already_planned, owners = _plan_state(row["fragments"])
            for offset, raw_hex, field in writes:
                raw = bytes.fromhex(raw_hex)
                if not raw or offset < 0 or offset + len(raw) > 0x200:
                    raise ValueError("Primary field fragment exceeds the native host 0x200 row")
                positions = range(offset, offset + len(raw))
                if all(already_planned.get(position) == value
                       for position, value in zip(positions, raw)):
                    # A later component repeating an already planned byte with the same value
                    # adds nothing; only the first plan is cited.
                    redundant_fragments += 1
                    continue
                conflicting = [position for position, value in zip(positions, raw)
                               if position in already_planned and already_planned[position] != value]
                if conflicting:
                    super_session = field.get("supersedes") if isinstance(field, dict) else None
                    replaced = _supersede_fragment(row["fragments"], owners, conflicting,
                                                   offset, len(raw), super_session, path,
                                                   source_index)
                    if replaced is None:
                        raise ValueError(f"Conflicting primary field fragments for row {source_index} "
                                         f"byte {conflicting[0]:#x} from {path}")
                    already_planned, owners = _plan_state(row["fragments"])
                for position, value in zip(positions, raw):
                    already_planned[position] = value
                row["fragments"].append({"offset_bytes": offset, "length_bytes": len(raw), "raw_hex": raw.hex(),
                                         "component_kind": kind,
                                         "component_ref": f"data/{filename}#/primary_field_projections/{index}"})
    for row in rows.values():
        planned = {}
        for fragment in row["fragments"]:
            for offset, value in enumerate(bytes.fromhex(fragment["raw_hex"]), start=fragment["offset_bytes"]):
                if offset in planned and planned[offset] != value:
                    raise ValueError(f"Conflicting primary field fragments for row {row['source_primary_index']} byte {offset:#x}")
                planned[offset] = value
        unknown = []
        start = None
        for offset in range(0x201):
            if offset < 0x200 and offset not in planned:
                if start is None:
                    start = offset
            elif start is not None:
                unknown.append({"offset_bytes": start, "length_bytes": offset - start})
                start = None
        row.update({"planned_byte_count": len(planned), "unknown_byte_count": 0x200 - len(planned),
                    "unknown_byte_ranges": unknown, "complete_host_record": False,
                    "conditions": "all fragment consumer, image-operand and raw-stage conditions remain applicable"})
    records = [rows[index] for index in sorted(rows)]
    return {"schema": "aio.primary-host-sparse-records.v1", "source_title": "CMBS", "target_title": "CMSF2",
            "host_row_stride_bytes": 0x200, "runtime_ready": False, "identity_mapping_status": "unmapped",
            "complete_host_primary_records_emitted": 0, "source_capture_stage": "static_image_not_effective_initialization",
            "target_stage": "sparse_planned_fields_not_applied", "records": records,
            "limits": ["Unknown bytes are omitted, never zero-filled or borrowed from a host template.",
                       "Planned-byte coverage does not establish effective initialization, identity, or a complete unit."],
            "summary": {"source_primary_rows": len(records), "planned_bytes": sum(r["planned_byte_count"] for r in records),
                        "minimum_planned_bytes_per_row": min((r["planned_byte_count"] for r in records), default=0),
                        "maximum_planned_bytes_per_row": max((r["planned_byte_count"] for r in records), default=0),
                        "redundant_fragments_skipped": redundant_fragments,
                        "complete_host_primary_records_emitted": 0}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = compose_primary_record_plans(args.data_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
