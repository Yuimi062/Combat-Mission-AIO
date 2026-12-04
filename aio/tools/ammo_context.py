#!/usr/bin/env python3
"""Resolve CMBS's native conditional Ammo replacement before host ID translation.

This is a source-domain operation, not an Ammo crosswalk. The two signed context
arguments deliberately retain their positional names until caller semantics close.
Evidence: analysis/porting_wave28_ammo_replacement_listing.json (CMBS 005C50F0).
"""

from __future__ import annotations

import argparse
import json
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from export_ammo_records import LAYOUTS, load_json, load_table, write_json


MAX_SOURCE_ID = LAYOUTS["CMBS"]["max_id"]
EVIDENCE = "analysis/porting_wave28_ammo_replacement_listing.json"


def _signed_context(value: int | None) -> int | None:
    if value is not None and (type(value) is not int or not -(1 << 31) <= value < (1 << 31)):
        raise ValueError("Ammo replacement context must be a signed 32-bit integer or None")
    return value


def replacement_fields(raw: bytes) -> dict[str, int]:
    if len(raw) != 0x6C:
        raise ValueError("Ammo replacement requires an exact 0x6C source row")
    threshold_a, threshold_b, replacement_id = struct.unpack_from("<iii", raw, 0x5C)
    return {"threshold_a_i32": threshold_a, "threshold_b_i32": threshold_b,
            "replacement_id_i32": replacement_id}


def resolve_source_request(rows: dict[int, bytes], source_id: int,
                           context_limit_a: int | None = None,
                           context_limit_b: int | None = None) -> dict[str, Any]:
    """Follow exactly the native branch, leaving unknown context explicit.

    A positive replacement is taken if B < row[60], or if B == row[60]
    and A < row[5C]. Values are signed as in CMP/JL/JGE. The native loop
    also indexes row zero. A repeated row is reported instead of reproducing
    an infinite loop; no arbitrary iteration limit or fallback ID is used.
    """
    if type(source_id) is not int or not 0 <= source_id <= 0xFFFFFFFF:
        raise ValueError("source Ammo request must fit the native uint32 input")
    context_limit_a = _signed_context(context_limit_a)
    context_limit_b = _signed_context(context_limit_b)
    current, visited, path = source_id, set(), []
    result: dict[str, Any] = {
        "source_ammo_id": source_id, "final_source_ammo_id": None,
        "context_limit_a": context_limit_a, "context_limit_b": context_limit_b,
        "replacement_path": path, "native_helper": "CMBS FUN_005C50F0",
        "evidence": EVIDENCE, "host_ammo_id": None,
    }
    while True:
        if current > MAX_SOURCE_ID:
            # JS rejects initially negative inputs; JNC ends on a high target.
            result.update(status="NATIVE_OUT_OF_RANGE", native_result_id=current)
            return result
        if current not in rows:
            raise ValueError(f"missing exact CMBS Ammo row {current}")
        if current in visited:
            result.update(status="NATIVE_NONTERMINATING", repeated_source_id=current)
            return result
        visited.add(current)
        fields = replacement_fields(rows[current])
        step: dict[str, Any] = {"source_ammo_id": current, **fields}
        path.append(step)
        target, threshold = fields["replacement_id_i32"], fields["threshold_b_i32"]
        if target <= 0 or threshold <= 0:
            step["branch"] = "terminal_nonpositive_replacement_or_threshold"
            break
        if context_limit_b is None:
            step["branch"] = "context_b_required"
            result.update(status="CONTEXT_REQUIRED", pending_source_ammo_id=current)
            return result
        if context_limit_b > threshold:
            step["branch"] = "keep_context_b_above_threshold"
            break
        if context_limit_b == threshold:
            if context_limit_a is None:
                step["branch"] = "context_a_required"
                result.update(status="CONTEXT_REQUIRED", pending_source_ammo_id=current)
                return result
            if context_limit_a >= fields["threshold_a_i32"]:
                step["branch"] = "keep_equal_b_context_a_at_or_above_threshold"
                break
        step["branch"] = "replace"
        current = target
    result.update(status="SOURCE_RESOLVED", final_source_ammo_id=current)
    return result


def translate_source_request(rows: dict[int, bytes], source_id: int,
                             context_limit_a: int | None = None,
                             context_limit_b: int | None = None,
                             approved_mapping: dict[int, int] | None = None) -> dict[str, Any]:
    """Translate only a resolved source row through a caller-supplied approved map.

    This function does not approve byte-equality candidates, model-selector maps
    or old fuzzy matches. A caller must supply only whole-Ammo mappings whose
    dependencies and target record allocation have been independently resolved.
    """
    result = resolve_source_request(rows, source_id, context_limit_a, context_limit_b)
    if result["status"] != "SOURCE_RESOLVED":
        return result
    final_id = result["final_source_ammo_id"]
    if final_id not in (approved_mapping or {}):
        result["status"] = "UNMAPPED"
        return result
    host_id = approved_mapping[final_id]
    # Zero is a sentinel, never a successful nonzero source Ammo conversion.
    if type(host_id) is not int or host_id < 0 or host_id > 0xFFFFFFFF or (final_id and not host_id):
        raise ValueError(f"invalid approved host Ammo ID for source {final_id}")
    # These native dynamic selectors cannot be allocated as ordinary Ammo rows.
    if host_id in (0x251, 0x252, 0x253):
        raise ValueError(f"reserved/outside-normal host Ammo selector {host_id:#x}")
    result.update(status="HOST_RESOLVED", host_ammo_id=host_id)
    return result


def replacement_catalog(rows: dict[int, bytes]) -> dict[str, Any]:
    entries, conditional_ids = [], []
    for row_id, raw in sorted(rows.items()):
        fields = replacement_fields(raw)
        active = fields["replacement_id_i32"] > 0 and fields["threshold_b_i32"] > 0
        if active:
            conditional_ids.append(row_id)
        entries.append({"source_ammo_id": row_id, **fields,
                        "conditional_replacement_active": active,
                        "target_in_captured_range": (fields["replacement_id_i32"] in rows) if active else None})
    return {"rows": entries, "conditional_source_ids": conditional_ids,
            "source_domain_only": True, "host_conversion_complete": False,
            "rule": "replace when signed B < row+60, or B == row+60 and signed A < row+5C",
            "argument_semantics": "positional signed context; no calendar-label inference",
            "evidence": EVIDENCE}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("aio/db/derived/equipment/cmbs_ammo_ghidra.json"))
    parser.add_argument("--equipment", type=Path, help="source equipment dependency catalog")
    parser.add_argument("--context-a", type=int)
    parser.add_argument("--context-b", type=int)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        inputs = [args.source] + ([args.equipment] if args.equipment else [])
        if args.output.resolve() in {path.resolve() for path in inputs}:
            raise ValueError("output must not overwrite a source catalog")
        rows = load_table(args.source, "CMBS")
        requests = (load_json(args.equipment)["equipment_dependencies"]["source_ammo_packet_requests"]
                    if args.equipment else [])
        resolved = [{"request_index": index,
                     "request": request,
                     "resolution": translate_source_request(rows, request["packet_id"], args.context_a, args.context_b)}
                    for index, request in enumerate(requests)]
        output = {"schema": "aio.ammo.source-context.v1", "replacement_catalog": replacement_catalog(rows),
                  "requests": resolved, "request_status_counts": dict(Counter(item["resolution"]["status"] for item in resolved)),
                  "approved_host_mappings": 0, "runtime_ready": False}
        write_json(args.output, output)
        print(json.dumps({"output": str(args.output), "conditional_rows": len(output["replacement_catalog"]["conditional_source_ids"]),
                          "requests": len(resolved), "status_counts": output["request_status_counts"]}))
    except (OSError, ValueError, KeyError, TypeError, struct.error) as exc:
        parser.exit(2, f"refused: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
