#!/usr/bin/env python3
"""Resolve native personnel-role reuse from captured rows and Name semantics.

Only exact payload equivalence and equal title-local Name meanings are accepted.
The capture's external row index is excluded; ambiguous matches remain unresolved.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

from convert_cmbs_common_personnel_roles import build_common_personnel_role_bindings


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_role_catalog_wave62.json"
VIEW_BYTES = 0x6C
PAYLOAD_BYTES = VIEW_BYTES - 4
SECTION = "template_index_0x6c_domain_consumer_rows"


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _role_views(capture: dict[str, Any], *, base: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    section = capture[SECTION]
    if (int(section["base"], 16) != base or section["stride_bytes"] != VIEW_BYTES
            or section["read_length_bytes"] != VIEW_BYTES):
        raise ValueError("role capture consumer origin or stride changed")
    observed = set()
    for template in capture["native_template_wirekey_reader_scan"]["entries"]:
        window = bytes.fromhex(template["indexed_window_hex"])
        if len(window) != 0x18:
            raise ValueError("native template indexed window must contain 0x18 bytes")
        observed.add(struct.unpack_from("<I", window, 4)[0])
    rows = section["entries"]
    if not isinstance(rows, list):
        raise ValueError("role capture entries must be an array")
    indices = [row["index"] for row in rows]
    if len(set(indices)) != len(indices) or set(indices) != observed:
        raise ValueError("role capture must cover every reader-observed role index exactly once")
    parsed = []
    for position, row in enumerate(rows):
        index = row["index"]
        if type(index) is not int or not 0 <= index <= 0xFFFFFFFF:
            raise ValueError("role index must be an unsigned DWORD")
        address = base + index * VIEW_BYTES
        if address > 0xFFFFFFFF - VIEW_BYTES or int(row["address"], 16) != address:
            raise ValueError("role index does not address the captured window")
        raw = bytes.fromhex(row["raw_hex"])
        prefix = bytes.fromhex(row["preceding_4byte_window_hex"])
        if (len(raw) != VIEW_BYTES or len(prefix) != 4
                or int(row["preceding_4byte_window_address"], 16) != address - 4
                or struct.unpack("<I", prefix)[0] != index):
            raise ValueError("role leading index and consumer window disagree")
        parsed.append({"index": index, "position": position, "address": address,
                       "raw": raw, "payload": raw[:PAYLOAD_BYTES]})
    by_index = {row["index"]: row for row in parsed}
    adjacent = 0
    for row in parsed:
        if row["index"] + 1 in by_index:
            if struct.unpack_from("<I", row["raw"], PAYLOAD_BYTES)[0] != row["index"] + 1:
                raise ValueError("role trailing window DWORD disagrees with next leading index")
            adjacent += 1
    return parsed, {"reader_observed_indices": sorted(observed), "captured_role_windows": len(parsed),
                    "matching_leading_indices": len(parsed), "matching_adjacent_boundaries": adjacent,
                    "consumer_stride_bytes": VIEW_BYTES, "payload_bytes": PAYLOAD_BYTES,
                    "scope": "template-reader-referenced role views, not native table capacity"}


def _name_meanings(names: list[dict[str, Any]], row: dict[str, Any], title: str) -> list[dict[str, Any]]:
    values = struct.unpack_from("<2I", row["payload"])
    result = []
    for index in values:
        if index >= len(names):
            raise ValueError(f"{title} role Name index {index} is unavailable")
        item = names[index]
        if (item.get("source_title") != title or item.get("source_section") != "Name"
                or item.get("source_index") != index or not isinstance(item.get("text"), str)
                or not isinstance(item.get("translations"), dict)):
            raise ValueError(f"{title} Name entry {index} provenance is invalid")
        result.append({"text": item["text"], "translations": item["translations"]})
    return result


def build_personnel_role_catalog(root: Path = ROOT) -> dict[str, Any]:
    root = Path(root).resolve()
    # Reuse the existing paired Name-consumer and exact configuration-key proof.
    witness = build_common_personnel_role_bindings(root)
    captures = {title: _load(root / f"analysis/porting_wave55_native_{label}.json")
                for title, label in (("CMBS", "cmbs"), ("CMSF2", "cmsf2"))}
    if (captures["CMBS"].get("program") != "cmbs_unpacked.exe"
            or captures["CMSF2"].get("program") != "CM Shock Force 2.exe"):
        raise ValueError("unexpected source or host native program")
    source, source_layout = _role_views(captures["CMBS"], base=0x00B7C164)
    host, host_layout = _role_views(captures["CMSF2"], base=0x00B6BE24)
    dictionaries = {title: _load(root / f"db/dictionaries/{label}_names.json")
                    for title, label in (("CMBS", "cmbs"), ("CMSF2", "cmsf2"))}
    meanings = {title: {row["index"]: _name_meanings(dictionaries[title], row, title)
                        for row in rows}
                for title, rows in (("CMBS", source), ("CMSF2", host))}
    bindings = []
    unresolved = []
    for row in source:
        matches = [other for other in host
                   if row["payload"][8:] == other["payload"][8:]
                   and meanings["CMBS"][row["index"]] == meanings["CMSF2"][other["index"]]]
        if len(matches) != 1:
            unresolved.append({"source_index": row["index"],
                               "status": "NO_EQUIVALENT_CAPTURED_ROLE" if not matches else "AMBIGUOUS_EQUIVALENT_ROLES",
                               "candidate_host_indices": [other["index"] for other in matches],
                               "source_name_meanings": meanings["CMBS"][row["index"]]})
            continue
        other = matches[0]
        bindings.append({
            "source_index": row["index"], "host_index": other["index"],
            "binding_kind": "native_host_role_payload_reuse",
            "source_name_indices": list(struct.unpack_from("<2I", row["payload"])),
            "host_name_indices": list(struct.unpack_from("<2I", other["payload"])),
            "name_meanings": meanings["CMBS"][row["index"]],
            "equal_non_name_payload_bytes": PAYLOAD_BYTES - 8,
            "source_capture_ref": f"analysis/porting_wave55_native_cmbs.json#/{SECTION}/entries/{row['position']}",
            "host_capture_ref": f"analysis/porting_wave55_native_cmsf2.json#/{SECTION}/entries/{other['position']}",
        })
    role_map = {str(row["source_index"]): row["host_index"] for row in bindings}
    if role_map.get("9") != witness["role_map"]["9"]:
        raise ValueError("catalog contradicts the independently established role-9 binding")
    return {
        "schema": "aio.cmx2.personnel-role-catalog.wave62.v1", "source_title": "CMBS", "target_title": "CMSF2",
        "runtime_ready": False, "native_host_reuse_only": True, "target_raw_records_emitted": False,
        "write_intents": [], "role_map": role_map, "bindings": bindings, "unresolved_roles": unresolved,
        "layout_evidence": {"source": source_layout, "host": host_layout},
        "name_consumer_evidence": witness["evidence"],
        "summary": {"source_reader_observed_roles": len(source), "host_reader_observed_roles": len(host),
                    "native_role_payload_bindings": len(bindings), "unresolved_source_roles": len(unresolved)},
        "limits": [
            "Only unique, fully matching 104-byte role payloads after title-local Name translation are reused.",
            "Both Name fields must have exactly equal text and language dictionaries; IDs alone are never a match.",
            "The external index prefix and next row's leading index are layout evidence, not role payload bytes.",
            "This emits data identity bindings, not complete personnel profiles, native table registration, or runtime units.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_personnel_role_catalog(args.root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], ensure_ascii=False))
    print(f"Wrote {args.output}; runtime_ready=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
