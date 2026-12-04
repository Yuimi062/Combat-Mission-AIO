"""Apply narrowly evidenced source startup model-token bindings to a derived view.

The normalized source database remains untouched. Bindings are accepted only
when each source row still matches the captured record/version/token/header
metadata captured with the native initialization evidence.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

SUPPORTED_BINDING_IDS = {
    "cmbs": {60, 71, 73, 76},
    "cmrt": {7, 8, 12, 51, 72},
}

def _record_index(records: List[Dict[str, Any]], label: str) -> Dict[int, Dict[str, Any]]:
    result: Dict[int, Dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("id"), int):
            raise ValueError(f"{label} contains a record without an integer id")
        record_id = record["id"]
        if record_id in result:
            raise ValueError(f"{label} contains duplicate record id {record_id}")
        result[record_id] = record
    return result


def _token_value(record: Dict[str, Any]) -> str:
    token = record.get("token")
    if not isinstance(token, dict):
        raise ValueError(f"vehicle {record.get('id')} has no token object")
    value = token.get("value", "")
    return value.strip() if isinstance(value, str) else ""


def resolve_vehicle_model_bindings(
    title: str, dbroot: Path, normalized_vehicle_list: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Return a derived vehicle model view and the binding status metadata.

    Args:
        title: Normalized source title (for example ``cmbs``).
        dbroot: AIO database root, normally ``aio/db``.
        normalized_vehicle_list: Loaded normalized vehicle records.

    Returns a mapping with ``model_view`` (records for downstream consumers)
    and ``binding_status``. The original list and its nested records are never
    mutated. Titles without an evidenced profile pass through unchanged. A missing binding file
    also passes through unchanged; an existing but stale/mismatched binding
    raises ValueError instead of silently applying a fallback.
    """
    vehicles = list(normalized_vehicle_list)
    title_key = title.casefold()
    title_upper = title_key.upper()
    if title_key not in SUPPORTED_BINDING_IDS:
        return {
            "model_view": vehicles,
            "binding_status": {"status": "NOT_APPLICABLE", "title": title},
        }

    binding_path = Path(dbroot) / "derived" / "vehicle_model_bindings" / f"{title_key}.json"
    if not binding_path.is_file():
        return {
            "model_view": vehicles,
            "binding_status": {
                "status": "NOT_PRESENT",
                "title": title_key,
                "binding_file": str(binding_path),
            },
        }

    with binding_path.open("r", encoding="utf-8-sig") as stream:
        document = json.load(stream)
    if document.get("schema") != "cmx2-aio-vehicle-model-bindings/v1" or document.get("title") != title_key:
        raise ValueError(f"unsupported {title_upper} vehicle binding document: {binding_path}")
    bindings = document.get("bindings")
    if not isinstance(bindings, list):
        raise ValueError(f"{title_upper} vehicle binding document has no bindings array")

    records = _record_index(vehicles, "normalized vehicle list")
    evidence_by_id: Dict[int, Dict[str, Any]] = {}
    for binding in bindings:
        if not isinstance(binding, dict) or not isinstance(binding.get("vehicle_id"), int):
            raise ValueError(f"{title_upper} vehicle binding has no integer vehicle_id")
        vehicle_id = binding["vehicle_id"]
        if vehicle_id in evidence_by_id:
            raise ValueError(f"duplicate {title_upper} vehicle binding for id {vehicle_id}")
        evidence_by_id[vehicle_id] = binding
    if set(evidence_by_id) != SUPPORTED_BINDING_IDS[title_key]:
        raise ValueError(f"{title_upper} binding scope must remain exactly vehicle ids {sorted(SUPPORTED_BINDING_IDS[title_key])}")

    model_view = list(vehicles)
    view_positions = {record["id"]: index for index, record in enumerate(model_view)}
    applied: Dict[str, Dict[str, Any]] = {}
    for vehicle_id, binding in evidence_by_id.items():
        child = records.get(vehicle_id)
        parent_id = binding.get("parent_id")
        parent = records.get(parent_id) if isinstance(parent_id, int) else None
        if child is None or parent is None:
            raise ValueError(f"{title_upper} binding {vehicle_id} requires child and parent rows in the normalized input")

        expected_child = {
            "source_title": title_upper,
            "source_version": binding.get("source_version"),
            "source_ref": binding.get("child_source_ref"),
            "token_source_ref": binding.get("child_token_source_ref"),
            "raw_token": binding.get("expected_raw_token"),
            "header_hex": binding.get("expected_header_reserved_raw_hex"),
        }
        actual_child = {
            "source_title": child.get("source_title"),
            "source_version": child.get("source_version"),
            "source_ref": child.get("source_ref"),
            "token_source_ref": (child.get("token") or {}).get("source_ref"),
            "raw_token": _token_value(child),
            "header_hex": ((child.get("header_reserved") or {}).get("raw_hex_preview") or "").casefold(),
        }
        if actual_child != expected_child:
            raise ValueError(f"{title_upper} binding {vehicle_id} child metadata no longer matches its evidence")

        expected_parent = {
            "source_title": title_upper,
            "source_version": binding.get("source_version"),
            "source_ref": binding.get("parent_source_ref"),
            "token_source_ref": binding.get("parent_token_source_ref"),
            "token": binding.get("expected_parent_token"),
        }
        actual_parent = {
            "source_title": parent.get("source_title"),
            "source_version": parent.get("source_version"),
            "source_ref": parent.get("source_ref"),
            "token_source_ref": (parent.get("token") or {}).get("source_ref"),
            "token": _token_value(parent),
        }
        if actual_parent != expected_parent:
            raise ValueError(f"{title_upper} binding {vehicle_id} parent row no longer matches its evidence")

        try:
            encoded_header = bytes.fromhex(actual_child["header_hex"][:8])
            actual_parent_id = int.from_bytes(encoded_header, byteorder="little", signed=False)
        except ValueError as exc:
            raise ValueError(f"{title_upper} binding {vehicle_id} has malformed parent-index bytes") from exc
        if actual_parent_id != parent_id:
            raise ValueError(f"{title_upper} binding {vehicle_id} parent index does not match its raw header")

        override = binding.get("local_override") or {}
        if override.get("applies") and not override.get("value"):
            raise ValueError(f"{title_upper} binding {vehicle_id} declares an empty local override")
        effective_token = override.get("value") if override.get("applies") else expected_parent["token"]
        if effective_token != binding.get("effective_token") or not effective_token:
            raise ValueError(f"{title_upper} binding {vehicle_id} has an invalid effective token")
        effective_token_source_ref = (
            f"Offset {override['offset']} (VA {override['ghidra_read_address']})"
            if override.get("applies")
            else binding.get("parent_token_source_ref")
        )

        view_record = dict(child)
        view_token = dict(child["token"])
        view_token.update({
            "raw_value": expected_child["raw_token"],
            "value": effective_token,
            "source_evidence": view_token.get("evidence", "UNKNOWN"),
            "evidence": "INFERRED",
            "binding_status": binding.get("status", "INFERRED_STATIC_INITIALIZATION"),
        })
        view_record["token"] = view_token
        view_record["vehicle_model_binding"] = {
            "status": binding.get("status", "INFERRED_STATIC_INITIALIZATION"),
            "parent_id": parent_id,
            "child_source_ref": binding.get("child_source_ref"),
            "parent_source_ref": binding.get("parent_source_ref"),
            "parent_token_source_ref": binding.get("parent_token_source_ref"),
            "effective_token_source_ref": effective_token_source_ref,
            "raw_token": expected_child["raw_token"],
            "effective_token": effective_token,
            "local_override_applies": bool(override.get("applies")),
            "guard_validation_scope": {
                "status": "STATIC_GHIDRA_SOURCE_CAPTURE_ONLY",
                "fields": ["child +0x204", "parent +0x8"],
                "validated_against_normalized_database": False,
                "evidence_file": document.get("evidence", {}).get("raw_queries"),
            },
        }
        model_view[view_positions[vehicle_id]] = view_record
        applied[str(vehicle_id)] = {
            "status": binding.get("status", "INFERRED_STATIC_INITIALIZATION"),
            "raw_token": expected_child["raw_token"],
            "effective_token": effective_token,
            "parent_id": parent_id,
            "child_source_ref": binding.get("child_source_ref"),
            "parent_source_ref": binding.get("parent_source_ref"),
            "effective_token_source_ref": effective_token_source_ref,
            "local_override_applies": bool(override.get("applies")),
        }

    return {
        "model_view": model_view,
        "binding_status": {
            "status": "APPLIED_STATIC_BINDINGS",
            "title": title_key,
            "binding_file": str(binding_path),
            "evidence_status": document.get("status", "UNKNOWN"),
            "live_runtime_verified": bool(document.get("evidence", {}).get("live_runtime_verified", False)),
            "bindings": applied,
        },
    }
