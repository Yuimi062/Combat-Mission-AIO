#!/usr/bin/env python3
"""Prepare the paired native 48-byte model-token window as sparse host writes.

The source is inherited/effective CMBS data, never a guessed host template.
Only the replacement token and NUL are written; the rest of the host row and
unused window tail remain untouched. Host vehicle identities remain unbound.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from export_materialized_vehicle_records import materialize_vehicle_records

AIO_ROOT = Path(__file__).resolve().parents[1]
PREFIX = "aio_cmbs_"
SOURCE_OFFSET = 0x255A
HOST_OFFSET = 0x2482
WINDOW_BYTES = 0x30
DEFAULT_OUTPUT = AIO_ROOT / "db/derived/model_bindings/cmbs_wave31.json"


def build_model_token_projection(stage1: dict[str, Any]) -> dict[str, Any]:
    if (stage1.get("title") != "CMBS" or stage1.get("source_program") != "/cmbs_unpacked.exe"
            or stage1.get("source_stage") != "FUN_0073CF70"):
        raise ValueError("model binding requires the inherited/effective native CMBS stage1 catalog")
    rows = []
    for source in stage1["rows"]:
        raw = bytes.fromhex(source["effective_hex"])
        if len(raw) != 0x26A8:
            raise ValueError(f"source row {source['id']} has wrong native size")
        window = raw[SOURCE_OFFSET:SOURCE_OFFSET + WINDOW_BYTES]
        end = window.find(b"\0")
        item = {
            "source_vehicle_id": source["id"], "host_vehicle_id": None,
            "source_stage": "FUN_0073CF70", "source_offset_bytes": SOURCE_OFFSET,
            "target_offset_bytes": HOST_OFFSET, "native_write_window_bytes": WINDOW_BYTES,
            "source_window_hex": window.hex(), "host_identity_status": "UNBOUND",
            "runtime_ready": False, "complete_host_row_emitted": False,
        }
        if end < 0:
            item.update(status="SOURCE_TOKEN_NOT_TERMINATED_IN_WRITER_WINDOW", field_write_intent=None)
        elif end == 0:
            item.update(status="EMPTY_SOURCE_TOKEN", source_token="", target_token=None,
                        field_write_intent=None)
        else:
            token = window[:end].decode("ascii")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]*", token):
                raise ValueError(f"source row {source['id']}: unsupported exact model token {token!r}")
            target_token = PREFIX + token
            replacement = target_token.encode("ascii") + b"\0"
            if len(replacement) > WINDOW_BYTES:
                item.update(status="PREFIXED_TOKEN_EXCEEDS_NATIVE_WRITER_WINDOW", source_token=token,
                            target_token=target_token, field_write_intent=None)
            else:
                item.update(status="MODEL_TOKEN_FIELD_PROJECTED_HOST_ID_UNBOUND", source_token=token,
                            target_token=target_token, target_model_filename=target_token + ".mdr",
                            field_write_intent={"offset_bytes": HOST_OFFSET,
                                                "length_bytes": len(replacement),
                                                "raw_hex": replacement.hex()},
                            unwritten_window_tail="preserve target bytes; no semantics inferred")
        rows.append(item)
    return {
        "schema": "aio.cmbs.model-token-projection.v1", "source_title": "CMBS", "target_title": "CMSF2",
        "source_stage": "FUN_0073CF70", "rows": rows,
        "summary": {"source_rows": len(rows), "status_counts": dict(Counter(r["status"] for r in rows)),
                    "max_replacement_bytes_including_nul": max((r["field_write_intent"]["length_bytes"]
                        for r in rows if r["field_write_intent"]), default=0),
                    "complete_host_rows": 0},
        "native_evidence": "analysis/porting_wave31_model_writer_review.json",
        "scope": "paired native model-token writer window only; no private host identity, full row or geometry behavior inferred",
        "runtime_ready": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    source = materialize_vehicle_records(AIO_ROOT / "db/sourcerecords/cmbs_vehicles.json")
    result = build_model_token_projection(source)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), **result["summary"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
