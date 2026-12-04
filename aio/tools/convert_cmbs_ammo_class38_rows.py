"""Build a bounded, consumer-linked CMBS Ammo class38 field projection.

This emits source class/secondary rows as separate title-local nodes and only
lists fields whose source/host consumers use corresponding offsets and widths.
It does not assign CMSF2 row IDs or claim complete behavior equivalence.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

from convert_cmbs_ammo_class38 import (
    CLASS_STRIDE,
    SECONDARY_STRIDE,
)
from convert_cmbs_ammo_class38_fields import (
    SOURCE_CLASS_BASE,
    SOURCE_SECONDARY_BASE,
    SOURCE_PROGRAM,
    _rows_from_capture,
)


CLASS_FIELD_SPECS = (
    (0x08, 1, "raw byte", "FUN_005bf8f0 ↔ FUN_005b9640; class byte gates the paired secondary +0x04/+0x10 path"),
    (0x10, 4, "raw DWORD", "FUN_005b7d50 ↔ FUN_005b2070; constructor parameter; separate parent-owned smallarm work also references this field"),
    (0x14, 4, "float32", "FUN_005c1b00 ↔ FUN_005bb820; class float compared to title-local threshold"),
    (0x18, 1, "raw byte", "FUN_006a3450 ↔ FUN_0069b400; constructor gate"),
    (0x1C, 4, "raw DWORD", "FUN_006655a0 ↔ FUN_0065ddb0; nonzero allocation branch"),
    (0x68, 4, "float32", "FUN_0066b020 ↔ FUN_00663810; paired class-row scalar in bounded motion calculation"),
    (0x6C, 4, "uint32", "FUN_0066b020 ↔ FUN_00663810; paired class-row threshold/count input"),
)

SECONDARY_FIELD_SPECS = (
    (0x04, 1, "raw byte", "FUN_005bf8f0 ↔ FUN_005b9640; branch gate"),
    (0x05, 1, "raw byte", "FUN_006c40d0 ↔ FUN_006bbe60; zero-count branch"),
    (0x06, 1, "raw byte", "FUN_0066c160 ↔ FUN_00664950; branch condition"),
    (0x09, 1, "raw byte", "FUN_006c40d0 ↔ FUN_006bbe60; mode-2 branch"),
    (0x0A, 1, "raw byte", "FUN_0066c160 ↔ FUN_00664950; branch condition"),
    (0x0C, 4, "float32", "FUN_006655a0 ↔ FUN_0065ddb0; copied into calculation state"),
    (0x10, 4, "raw DWORD", "FUN_005bfd10 ↔ FUN_005b9a60 and FUN_006655a0 ↔ FUN_0065ddb0; copied/consumed at the same relative offset"),
    (0x14, 4, "raw DWORD", "FUN_005bfd10 ↔ FUN_005b9a60 and FUN_006655a0 ↔ FUN_0065ddb0; copied/consumed at the same relative offset"),
    (0x18, 4, "raw DWORD", "FUN_005bfd10 ↔ FUN_005b9a60 and FUN_006655a0 ↔ FUN_0065ddb0; copied/consumed at the same relative offset"),
    (0x1C, 4, "raw DWORD", "FUN_005bfd10 ↔ FUN_005b9a60 and FUN_006655a0 ↔ FUN_0065ddb0; copied/consumed at the same relative offset"),
)


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _field(row: bytes, offset: int, width: int, kind: str, consumer: str) -> dict[str, Any]:
    raw = row[offset:offset + width]
    result: dict[str, Any] = {
        "source_offset": f"0x{offset:02X}",
        "target_record_offset": f"0x{offset:02X}",
        "width": width,
        "raw_hex": raw.hex(),
        "consumer_read_kind": kind,
        "consumer_evidence": consumer,
    }
    if kind == "float32":
        result["decoded_float32"] = struct.unpack("<f", raw)[0]
    elif kind == "uint32":
        result["decoded_uint32"] = int.from_bytes(raw, "little", signed=False)
    elif width == 1:
        result["decoded_u8"] = raw[0]
    return result


def build_projection(catalog: dict[str, Any], captures: dict[str, Any]) -> dict[str, Any]:
    if catalog.get("schema") != "aio.ammo.class38.consumer_views.v1":
        raise ValueError("unexpected Wave33 class38 catalog schema")
    src = catalog["source"]
    if src.get("title") != "CMBS":
        raise ValueError("source catalog must be CMBS")
    classes = _rows_from_capture(captures, "source_class_rows", SOURCE_PROGRAM,
                                 SOURCE_CLASS_BASE, CLASS_STRIDE)
    secondary = _rows_from_capture(captures, "source_secondary_views", SOURCE_PROGRAM,
                                   SOURCE_SECONDARY_BASE, SECONDARY_STRIDE)
    class_views = {int(x["class_view_index"]): x for x in src["referenced_class_views"]}
    secondary_views = {int(x["secondary_view_index"]): x for x in src["referenced_secondary_views"]}
    ammo_by_class: dict[int, list[int]] = {}
    for ammo in src["ammo_rows"]:
        ammo_by_class.setdefault(int(ammo["class38_index"]), []).append(int(ammo["ammo_id"]))

    class_nodes = []
    for index, view in sorted(class_views.items()):
        row = classes[index]
        if row.hex() != view["raw_hex"]:
            raise ValueError(f"class row {index}: source catalog and exact capture disagree")
        nested = int.from_bytes(row[4:8], "little", signed=False)
        if nested != int(view["nested_secondary_index"]) or nested not in secondary_views:
            raise ValueError(f"class row {index}: invalid or stale nested secondary index")
        class_nodes.append({
            "source_class38_index": index,
            "source_ammo_ids": sorted(ammo_by_class.get(index, [])),
            "source_address": view["address"],
            "source_secondary_index": nested,
            "target_class38_index": None,
            "target_identity_status": "UNASSIGNED",
            "consumer_field_projection": [
                _field(row, off, width, kind, consumer)
                for off, width, kind, consumer in CLASS_FIELD_SPECS
            ],
            "source_only_or_unresolved": [
                {"offset": "0x04", "width": 4, "role": "title-local secondary index; must be rebound after allocating a host secondary row"},
                {"offset": "0x70-0x74", "width": "unresolved tail fields", "role": "some direct consumers exist, but their downstream helper/data domains are not closed; no target write emitted"},
                {"offset": "0x00-0x07,0x0C-0x0F,0x20-0x67,0x70-0x77", "role": "not fully classified; preserved in source capture, not emitted as target writes"},
            ],
            "full_row_conversion": False,
        })

    secondary_nodes = []
    for index, view in sorted(secondary_views.items()):
        row = secondary[index]
        if row.hex() != view["raw_hex"]:
            raise ValueError(f"secondary row {index}: source catalog and exact capture disagree")
        secondary_nodes.append({
            "source_secondary_index": index,
            "referencing_class38_indices": sorted(map(int, view["referencing_class_view_indices"])),
            "source_address": view["address"],
            "target_secondary_index": None,
            "target_identity_status": "UNASSIGNED",
            "consumer_field_projection": [
                _field(row, off, width, kind, consumer)
                for off, width, kind, consumer in SECONDARY_FIELD_SPECS
            ],
            "unresolved_offsets": [
                {"offset": "0x00-0x03", "reason": "no paired direct consumer established for this source/host field; bulk copying alone is not field-equivalence evidence"},
                {"offset": "0x07", "reason": "not classified"},
                {"offset": "0x08", "reason": "source FUN_006c23a0 has a direct read, but no paired host consumer is established"},
                {"offset": "0x0B", "reason": "not classified"},
            ],
            "full_row_conversion": False,
        })

    return {
        "schema": "aio.ammo.class38.consumer_linked_partial_rows.v1",
        "status": "PARTIAL_CONSUMER_FIELD_PROJECTION",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "source_program": SOURCE_PROGRAM,
        "target_program": "CM Shock Force 2.exe",
        "runtime_ready": False,
        "complete_class38_map": False,
        "approved_index_crosswalk": False,
        "row_strides": {"class38": CLASS_STRIDE, "secondary": SECONDARY_STRIDE},
        "summary": {
            "source_class_rows": len(class_nodes),
            "source_secondary_rows": len(secondary_nodes),
            "class_field_write_intents": len(class_nodes) * len(CLASS_FIELD_SPECS),
            "secondary_field_write_intents": len(secondary_nodes) * len(SECONDARY_FIELD_SPECS),
            "target_class_ids_assigned": 0,
            "target_secondary_ids_assigned": 0,
        },
        "scope": "Structured source-row projection for exact same-offset fields read by listed corresponding consumers; raw values are retained. This does not assert whole-record semantic equivalence or runtime readiness.",
        "identity_and_append_limit": {
            "class_link": "Class +0x04 is a source-local secondary-row index. It cannot be copied as a host index without a target secondary allocation/rebind.",
            "new_host_rows": "No native host capacity or safe append/registration boundary is established by the current captures. Observed maxima are reference envelopes only.",
            "policy": "Do not select same-number host IDs and do not write source rows into existing host rows by index.",
        },
        "class38_rows": class_nodes,
        "secondary_rows": secondary_nodes,
        "known_behavior_limits": [
            "Source FUN_006c40d0 has an extra virtual +0x80 check in the zero-count branch; the sparse byte inputs do not make the complete state functions equivalent.",
            "FUN_0066b020/FUN_00663810 consume class +0x68/+0x6C at matching offsets and branch structure. The checked source constants 0x00BB051C=1000.0f and 0x00BAECC8=0.001 (double) equal the host literals 1000.0 and 0.001; remaining dynamic inputs and complete behavior are not thereby proven equivalent.",
            "Class +0x70/+0x74 have direct references but their complete downstream domains are not in this projection.",
            "Secondary +0x08 has a source read without an established paired host consumer; it is left unresolved.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=Path("aio/db/derived/equipment/cmbs_ammo_class38_wave33.json"))
    parser.add_argument("--memory-capture", type=Path, default=Path("aio/analysis/porting_wave33_ammo_class38_memory.json"))
    parser.add_argument("--output", type=Path, default=Path("aio/db/derived/equipment/cmbs_ammo_class38_rows_wave35.json"))
    args = parser.parse_args()
    result = build_projection(_load(args.catalog), _load(args.memory_capture))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], **result["summary"], "runtime_ready": False, "output": str(args.output)}, sort_keys=True))


if __name__ == "__main__":
    main()
