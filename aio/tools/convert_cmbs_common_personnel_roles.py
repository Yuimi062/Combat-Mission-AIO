#!/usr/bin/env python3
"""Validate one explicit CMBS Soldier-class alias to a native CMSF2 row.

This is a narrow identity projection for class index 9. It does not copy or
emit either title's record bytes, and it does not make a personnel profile
runtime-ready.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINDINGS = ROOT / "db/identity/cmbs_common_personnel_roles.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_common_personnel_roles_wave59.json"
SOURCE_CAPTURE = "analysis/porting_wave55_native_cmbs.json"
HOST_CAPTURE = "analysis/porting_wave55_native_cmsf2.json"
SOURCE_NAMES = "db/dictionaries/cmbs_names.json"
HOST_NAMES = "db/dictionaries/cmsf2_names.json"

ROLE_BINDING = {
    "source_index": 9,
    "host_index": 9,
    "source_name_index": 332,
    "host_name_index": 345,
}
ROLE_VIEW_BYTES = 0x6C
SOURCE_ROLE_BASE = 0x00B7C164
HOST_ROLE_BASE = 0x00B6BE24
SOURCE_NAME_KEY_ADDRESS = 0x00B97654
HOST_NAME_KEY_ADDRESS = 0x00B95484
EXPECTED_NAME_KEY = bytes.fromhex("6e616d65000000006272696566696e67")


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _address(value: Any, expected: int, label: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{label}: missing captured address")
    try:
        actual = int(value, 16)
    except ValueError as exc:
        raise ValueError(f"{label}: invalid captured address") from exc
    if actual != expected:
        raise ValueError(f"{label}: expected 0x{expected:08X}, got 0x{actual:08X}")


def _raw_hex(value: Any, size: int, label: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{label}: missing raw_hex")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{label}: malformed raw_hex") from exc
    if len(raw) != size:
        raise ValueError(f"{label}: expected {size} bytes, got {len(raw)}")
    return raw


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _function(capture: dict[str, Any], entry: str) -> dict[str, Any]:
    functions = capture.get("template_row0_reference_functions", {}).get("functions")
    if not isinstance(functions, list):
        raise ValueError("native consumer functions are missing")
    matches = [f for f in functions if isinstance(f, dict)
               and str(f.get("entry", "")).lower() == entry.lower()]
    if len(matches) != 1 or not matches[0].get("decompile_completed"):
        raise ValueError(f"expected one complete native consumer at {entry}")
    return matches[0]


def _role_window(capture: dict[str, Any], *, title: str, base: int) -> bytes:
    domain = capture.get("template_index_0x6c_domain_consumer_rows")
    if not isinstance(domain, dict):
        raise ValueError(f"{title}: 0x6c descriptor consumer-window capture is missing")
    if domain.get("stride_bytes") != ROLE_VIEW_BYTES or domain.get("read_length_bytes") != ROLE_VIEW_BYTES:
        raise ValueError(f"{title}: unexpected descriptor consumer-window stride/length")
    if int(str(domain.get("base", "0")), 16) != base:
        raise ValueError(f"{title}: unexpected descriptor consumer-window origin")
    rows = domain.get("entries")
    matches = [row for row in rows if isinstance(row, dict) and row.get("index") == ROLE_BINDING[
        "source_index" if title == "CMBS" else "host_index"]]
    if len(matches) != 1:
        raise ValueError(f"{title}: expected exactly one captured class row index 9")
    row = matches[0]
    _address(row.get("address"), base + 9 * ROLE_VIEW_BYTES, f"{title} class row 9")
    return _raw_hex(row.get("raw_hex"), ROLE_VIEW_BYTES, f"{title} class row 9")


def _role_window_array_position(capture: dict[str, Any], *, title: str) -> int:
    domain = capture.get("template_index_0x6c_domain_consumer_rows")
    rows = domain.get("entries") if isinstance(domain, dict) else None
    if not isinstance(rows, list):
        raise ValueError(f"{title}: 0x6c descriptor consumer-window capture is missing")
    index = ROLE_BINDING["source_index" if title == "CMBS" else "host_index"]
    matches = [position for position, row in enumerate(rows)
               if isinstance(row, dict) and row.get("index") == index]
    if len(matches) != 1:
        raise ValueError(f"{title}: expected exactly one captured class row index {index}")
    return matches[0]


def _name_entry(path: Path, index: int, title: str) -> dict[str, Any]:
    entries = _load_json(path)
    if not isinstance(entries, list) or index >= len(entries):
        raise ValueError(f"{title}: Name dictionary index {index} is unavailable")
    entry = entries[index]
    if not isinstance(entry, dict):
        raise ValueError(f"{title}: malformed Name dictionary entry {index}")
    if (entry.get("source_title") != title or entry.get("source_section") != "Name"
            or entry.get("source_index") != index):
        raise ValueError(f"{title}: dictionary entry {index} is not the expected Name row")
    return entry


def _reader_selector_count(capture: dict[str, Any], *, title: str, index: int) -> int:
    scan = capture.get("native_template_wirekey_reader_scan")
    if not isinstance(scan, dict) or not isinstance(scan.get("entries"), list):
        raise ValueError(f"{title}: bounded native template-reader scan is missing")
    count = 0
    for row in scan["entries"]:
        if not isinstance(row, dict):
            continue
        raw = _raw_hex(row.get("captured_prefix_hex"), scan.get("captured_prefix_bytes", 20),
                       f"{title} template {row.get('native_index')} prefix")
        if len(raw) >= 8 and _u32(raw, 4) == index:
            count += 1
    return count


def _validate_binding(root: Path, binding_doc: dict[str, Any]) -> dict[str, Any]:
    if binding_doc.get("schema") != "aio.cmx2.common-personnel-roles.v1":
        raise ValueError("unexpected common-personnel-roles schema")
    if (binding_doc.get("source_title"), binding_doc.get("target_title")) != ("CMBS", "CMSF2"):
        raise ValueError("binding must explicitly map CMBS to CMSF2")
    rows = binding_doc.get("bindings", {}).get("soldier_class_0x6c")
    expected_row = {**ROLE_BINDING, "binding_kind": "native_host_reuse"}
    if rows != [expected_row]:
        raise ValueError("only the explicit Soldier class index 9 -> host index 9 binding is supported")

    source = _load_json(root / SOURCE_CAPTURE)
    host = _load_json(root / HOST_CAPTURE)
    if source.get("program") != "cmbs_unpacked.exe" or host.get("program") != "CM Shock Force 2.exe":
        raise ValueError("class row captures belong to unexpected native programs")

    source_raw = _role_window(source, title="CMBS", base=SOURCE_ROLE_BASE)
    host_raw = _role_window(host, title="CMSF2", base=HOST_ROLE_BASE)
    source_row_position = _role_window_array_position(source, title="CMBS")
    host_row_position = _role_window_array_position(host, title="CMSF2")
    if (_u32(source_raw, 0), _u32(source_raw, 4)) != (332, 332):
        raise ValueError("CMBS class row 9 Name indices differ from the captured binding")
    if (_u32(host_raw, 0), _u32(host_raw, 4)) != (345, 345):
        raise ValueError("CMSF2 class row 9 Name indices differ from the captured binding")
    byte_differences = [i for i, (s, h) in enumerate(zip(source_raw, host_raw, strict=True)) if s != h]
    if byte_differences != [0, 4]:
        raise ValueError(f"class row comparison changed outside the two title-local Name DWORDs: {byte_differences}")

    source_name = _name_entry(root / SOURCE_NAMES, 332, "CMBS")
    host_name = _name_entry(root / HOST_NAMES, 345, "CMSF2")
    if (source_name.get("text"), source_name.get("translations")) != (
            host_name.get("text"), host_name.get("translations")):
        raise ValueError("the source and host Name dictionary entries are not equivalent")

    source_key_section = source.get("template_index_0x6c_configuration_key_windows", {})
    host_key_section = host.get("template_index_0x6c_configuration_key_windows", {})
    source_key_rows = source_key_section.get("entries", [])
    host_key_rows = host_key_section.get("entries", [])
    if len(source_key_rows) != 1 or len(host_key_rows) != 1:
        raise ValueError("expected one captured source and host class-name configuration key")
    _address(source_key_rows[0].get("address"), SOURCE_NAME_KEY_ADDRESS, "CMBS class name key")
    _address(host_key_rows[0].get("address"), HOST_NAME_KEY_ADDRESS, "CMSF2 class name key")
    if (source_key_section.get("read_length_bytes") != 16
            or host_key_section.get("read_length_bytes") != 16
            or _raw_hex(source_key_rows[0].get("raw_hex"), 16, "CMBS class name key") != EXPECTED_NAME_KEY
            or _raw_hex(host_key_rows[0].get("raw_hex"), 16, "CMSF2 class name key") != EXPECTED_NAME_KEY):
        raise ValueError("source and host class-name configuration keys do not both equal captured `name` data")

    # The corresponding readers show both DWORDs being used as indices for a
    # configuration entry keyed by `name`; the display consumer emits the
    # selected entry into the soldier UI list.
    source_name_consumer = _function(source, "005d82f0")["decompiled_code"].lower()
    host_name_consumer = _function(host, "005d1f70")["decompiled_code"].lower()
    source_label_consumer = _function(source, "006cdcf0")["decompiled_code"].lower()
    host_label_consumer = _function(host, "006c5960")["decompiled_code"].lower()
    for code, needles, label in (
        (source_name_consumer, ("656d616e", "00b7c164", "0x6c"), "CMBS name-index consumer"),
        (host_name_consumer, ("656d616e", "00b6be24", "0x6c"), "CMSF2 name-index consumer"),
        (source_label_consumer, ("00b97654", "00b7c168", "0x6c"), "CMBS keyed-name consumer"),
        (host_label_consumer, ("00b95484", "00b6be28", "0x6c"), "CMSF2 keyed-name consumer"),
    ):
        if any(needle not in code for needle in needles):
            raise ValueError(f"{label}: expected native indexed-name path was not found")

    source_index9_references = _reader_selector_count(source, title="CMBS", index=9)
    host_index9_references = _reader_selector_count(host, title="CMSF2", index=9)
    if source_index9_references == 0 or host_index9_references == 0:
        raise ValueError("index 9 is not selected by the captured native template-reader sets")

    evidence = [item for item in binding_doc.get("evidence", [])
                if "/template_index_0x6c_domain_consumer_rows/entries/" not in item]
    evidence.extend([
        f"{SOURCE_CAPTURE}#/template_index_0x6c_domain_consumer_rows/entries/{source_row_position}",
        f"{HOST_CAPTURE}#/template_index_0x6c_domain_consumer_rows/entries/{host_row_position}",
    ])
    return {
        "schema": "aio.cmx2.common-personnel-role-aliases.wave59.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "native_host_reuse_only": True,
        "target_raw_records_emitted": False,
        "write_intents": [],
        "role_map": {"9": 9},
        "bindings": [{
            "source_descriptor_domain": "CMBS Soldier 0x6c class index",
            "host_descriptor_domain": "CMSF2 Soldier 0x6c class index",
            "source_index": 9,
            "host_index": 9,
            "source_name_indices": [332, 332],
            "host_name_indices": [345, 345],
            "source_name": {"text": source_name["text"], "translations": source_name["translations"]},
            "host_name": {"text": host_name["text"], "translations": host_name["translations"]},
            "name_index_fields": [
                {"row_offset": "0x00", "key": "name", "source_field_base": "0x00B7C164",
                 "host_field_base": "0x00B6BE24", "consumer_entries": ["0x005D82F0", "0x005D1F70"]},
                {"row_offset": "0x04", "key": "name", "source_field_base": "0x00B7C168",
                 "host_field_base": "0x00B6BE28", "source_key_data": "0x00B97654",
                 "host_key_data": "0x00B95484", "consumer_entries": ["0x006CDCF0", "0x006C5960"]},
            ],
            "captured_window_bytes": ROLE_VIEW_BYTES,
            "equal_bytes_except_title_local_name_indices": ROLE_VIEW_BYTES - 8,
            "differing_byte_offsets": ["0x00", "0x04"],
            "reader_observed_template_selector_counts": {
                "CMBS": source_index9_references,
                "CMSF2": host_index9_references,
            },
            "binding_kind": "native_host_reuse",
        }],
        "evidence": evidence + [
            SOURCE_CAPTURE,
            HOST_CAPTURE,
            SOURCE_NAMES,
            HOST_NAMES,
        ],
        "limits": binding_doc.get("limits", []),
    }


def build_common_personnel_role_bindings(
    root: Path, bindings_path: Path | None = None
) -> dict[str, Any]:
    """Validate the single explicit 0x6c class binding and return its ID map."""
    binding_file = bindings_path or (root / "db/identity/cmbs_common_personnel_roles.json")
    binding_doc = _load_json(binding_file)
    return _validate_binding(root, binding_doc)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--bindings", type=Path)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_common_personnel_role_bindings(args.root, args.bindings)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")
    print("validated Soldier class alias: CMBS 0x6c index 9 -> CMSF2 native index 9")
    print("runtime_ready=false; no target row bytes or write intents emitted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
