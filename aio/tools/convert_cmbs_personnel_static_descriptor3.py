#!/usr/bin/env python3
"""Inspect or build one explicitly keyed 0x38-byte native descriptor payload.

The target table index and positive signed-16 persistent key must be supplied by the caller to build bytes.
This tool does not allocate either identity or claim that a native table has room.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINDINGS = ROOT / "db/identity/cmbs_personnel_static_descriptor3_payload.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_static_descriptor3_payload_wave60.json"
SOURCE_CAPTURE = "analysis/porting_wave55_native_cmbs.json"
HOST_CAPTURE = "analysis/porting_wave55_native_cmsf2.json"
SOURCE_SECTION = "static_equipment_key_windows"
HOST_SECTION = "host_static_equipment_key_windows"
SOURCE_SCAN_SECTION = "descriptor_native_key_reader_scan"
HOST_SCAN_SECTION = "descriptor_native_key_reader_scan"
SOURCE_DESCRIPTOR_ID = 3
SOURCE_BASE = 0x00B61A44
HOST_BASE = 0x00B69E04
ROW_STRIDE = 0x3C
PAYLOAD_SIZE = 0x38
NAME_OFFSET = 0x08
NAME_END = 0x30


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _u32(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{label} must be an explicit unsigned 32-bit integer")
    return value


def _capture_rows(capture: dict[str, Any], section: str, expected_base: int) -> list[dict[str, Any]]:
    table = capture.get(section)
    rows = table.get("entries") if isinstance(table, dict) else None
    if not isinstance(rows, list):
        raise ValueError(f"capture section {section} is missing entries")
    if (table.get("stride_bytes") != ROW_STRIDE or table.get("read_length_bytes") != ROW_STRIDE
            or int(str(table.get("base", "0")), 16) != expected_base):
        raise ValueError(f"capture section {section} has unexpected base/stride")
    validated = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"capture section {section} contains a malformed row")
        index = row.get("index")
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index <= 0xFFFFFFFF or index in seen:
            raise ValueError(f"capture section {section} has invalid or duplicate row index")
        seen.add(index)
        if int(str(row.get("address", "0")), 16) != expected_base + index * ROW_STRIDE:
            raise ValueError(f"capture section {section} row {index} has unexpected address")
        raw = bytes.fromhex(row.get("raw_hex", ""))
        previous = bytes.fromhex(row.get("preceding_4byte_window_hex", ""))
        if len(raw) != ROW_STRIDE or len(previous) != 4:
            raise ValueError(f"capture section {section} row {index} has invalid byte length")
        if int.from_bytes(previous, "little") != index:
            raise ValueError(f"capture section {section} row {index} leading index mismatch")
        validated.append(row)
    return validated


def _capture_row(rows: list[dict[str, Any]], descriptor_id: int, section: str) -> dict[str, Any]:
    matches = [row for row in rows if row.get("index") == descriptor_id]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one captured descriptor {descriptor_id} in {section}")
    return matches[0]


def _asset_binding(binding: dict[str, Any], asset_mapping: dict[str, Any] | None,
                   asset_mapping_path: Path | None) -> dict[str, Any]:
    expected = binding.get("target_asset")
    if not isinstance(expected, dict):
        raise ValueError("identity binding must contain an exact target_asset snapshot")
    mapping_path = str(asset_mapping_path) if asset_mapping is None and asset_mapping_path is not None else None
    doc = asset_mapping if asset_mapping is not None else (_read_json(asset_mapping_path) if asset_mapping_path else None)
    if doc is None:
        return {**expected, "mapping_file": None, "mapping_source": "explicit_identity_snapshot"}
    rows = doc.get("models")
    if not isinstance(rows, list):
        raise ValueError("asset mapping must contain a models list")
    source_filename = expected.get("source_filename")
    source_virtual_path = expected.get("source_virtual_path")
    if source_filename != f"{binding['source_resource_name']}.mdr":
        raise ValueError("identity source filename does not match the captured descriptor stem")
    matches = [r for r in rows if isinstance(r, dict)
               and r.get("source_filename") == source_filename
               and r.get("source_virtual_path") == source_virtual_path]
    if len(matches) != 1:
        raise ValueError("expected exactly one exact source MDR asset mapping entry")
    asset = matches[0]
    # The archive file location is a local absolute path (host Data dir); it is not a
    # stable cross-machine identity. Compare only layout-invariant fields.
    invariant = ("source_filename", "source_virtual_path", "source_offset",
                 "source_size", "target_filename", "target_path")
    for field in invariant:
        if asset.get(field) != expected.get(field):
            raise ValueError(f"fresh asset mapping {field} differs from the exact identity snapshot")
    target_filename = asset.get("target_filename")
    if not target_filename.lower().endswith(".mdr"):
        raise ValueError("target asset mapping does not resolve to an MDR filename")
    target_stem = target_filename[:-4]
    if target_stem != binding.get("target_resource_stem"):
        raise ValueError("target resource stem does not match the exact mapped MDR filename")
    return {
        "mapping_file": mapping_path,
        "mapping_source": "fresh_explicit_asset_mapping",
        "target_filename": target_filename,
        "target_path": asset.get("target_path"),
        "source_filename": source_filename,
        "source_virtual_path": source_virtual_path,
        "source_archive_path": asset.get("source_archive_path"),
        "source_offset": asset["source_offset"],
        "source_size": asset["source_size"],
    }


def _reader_scan(capture: dict[str, Any], section: str, *, title: str, base: int, end: int,
                 expected_count: int) -> dict[str, Any]:
    scan = capture.get(section)
    if not isinstance(scan, dict):
        raise ValueError(f"capture section {section} is missing")
    stride = scan.get("stride_bytes")
    count = scan.get("reader_scan_entry_count")
    entries = scan.get("entries")
    if (int(str(scan.get("base", "0")), 16) != base
            or int(str(scan.get("end_exclusive", "0")), 16) != end
            or stride != ROW_STRIDE or count != expected_count
            or not isinstance(entries, list) or len(entries) != expected_count):
        raise ValueError(f"{title} reader scan has unexpected base/end/stride/count")
    if scan.get("scan_scope") != "complete_native_serialization_reader_comparison_domain_not_capacity":
        raise ValueError(f"{title} scan does not declare the expected finite reader scope")
    if scan.get("wire_key_consumption") != "signed16_MOVSX_to_signed32_before_compare":
        raise ValueError(f"{title} reader scan has unexpected signed-key interpretation")
    expected_site = ("source:006A84EB/006A84F0/006A84F4/006A84F8" if title == "source"
                     else "host:006A093B/006A0940/006A0944/006A0948")
    if expected_site not in scan.get("reader_instruction_sites", []):
        raise ValueError(f"{title} reader scan lacks its expected native Listing sites")
    keys: list[int] = []
    for index, row in enumerate(entries):
        if (not isinstance(row, dict) or not isinstance(row.get("index"), int)
                or isinstance(row.get("index"), bool) or row.get("index") != index):
            raise ValueError(f"{title} reader scan index sequence is incomplete at {index}")
        address = int(str(row.get("address", "0")), 16)
        if address != base + index * ROW_STRIDE:
            raise ValueError(f"{title} reader scan address mismatch at index {index}")
        raw = bytes.fromhex(row.get("key_raw_hex", ""))
        key = row.get("key_u32")
        if (len(raw) != 4 or not isinstance(key, int) or isinstance(key, bool)
                or int.from_bytes(raw, "little") != key):
            raise ValueError(f"{title} reader scan key bytes mismatch at index {index}")
        keys.append(key)
    if end - base != expected_count * ROW_STRIDE:
        raise ValueError(f"{title} reader scan geometry does not match the full entry count")
    if len(set(keys)) != expected_count:
        raise ValueError(f"{title} reader scan contains duplicate persistent keys")
    return {"base": f"0x{base:08X}", "end_exclusive": f"0x{end:08X}",
            "stride_bytes": ROW_STRIDE, "entry_count": expected_count,
            "scan_scope": scan["scan_scope"], "wire_key_consumption": scan["wire_key_consumption"],
            "reader_instruction_site": expected_site,
            "reader_key_values_u32": keys, "unique_key_count": len(set(keys))}


def build_descriptor3_payload(
    root: Path,
    *,
    target_descriptor_id: int | None = None,
    target_persistent_key: int | None = None,
    bindings_path: Path | None = None,
    asset_mapping_path: Path | None = None,
    asset_mapping: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Inspect source/asset input, or synthesize bytes with explicit ID and signed-positive key."""
    if (target_descriptor_id is None) != (target_persistent_key is None):
        raise ValueError("target_descriptor_id and target_persistent_key must be supplied together")
    if target_descriptor_id is not None:
        target_descriptor_id = _u32(target_descriptor_id, "target_descriptor_id")
        if (not isinstance(target_persistent_key, int) or isinstance(target_persistent_key, bool)
                or not 1 <= target_persistent_key <= 0x7FFF):
            raise ValueError("target_persistent_key must be an explicit positive signed-16 value in 1..0x7fff")

    binding_path = bindings_path or (root / "db/identity/cmbs_personnel_static_descriptor3_payload.json")
    binding = _read_json(binding_path)
    if binding.get("schema") != "aio.cmx2.personnel-static-descriptor3-payload.v1":
        raise ValueError("unexpected descriptor3 payload identity schema")
    if binding.get("source_title") != "CMBS" or binding.get("target_title") != "CMSF2":
        raise ValueError("descriptor3 conversion must explicitly target CMSF2")
    if binding.get("source_descriptor_id") != SOURCE_DESCRIPTOR_ID:
        raise ValueError("only source descriptor 3 is supported")

    source_capture = _read_json(root / SOURCE_CAPTURE)
    host_capture = _read_json(root / HOST_CAPTURE)
    if source_capture.get("program") != "cmbs_unpacked.exe" or host_capture.get("program") != "CM Shock Force 2.exe":
        raise ValueError("descriptor captures belong to unexpected programs")
    source_rows = _capture_rows(source_capture, SOURCE_SECTION, SOURCE_BASE)
    host_rows = _capture_rows(host_capture, HOST_SECTION, HOST_BASE)
    source_scan = _reader_scan(source_capture, SOURCE_SCAN_SECTION, title="source", base=SOURCE_BASE,
                               end=0x00B627DC, expected_count=58)
    host_scan = _reader_scan(host_capture, HOST_SCAN_SECTION, title="host", base=HOST_BASE,
                             end=0x00B6BE20, expected_count=137)
    source_row = _capture_row(source_rows, SOURCE_DESCRIPTOR_ID, SOURCE_SECTION)
    source_window = bytes.fromhex(source_row["raw_hex"])
    source_payload = source_window[:PAYLOAD_SIZE]
    source_key_u16 = int.from_bytes(source_payload[:2], "little")
    source_key_high = int.from_bytes(source_payload[2:4], "little")
    source_prefix_index = int.from_bytes(source_payload[4:8], "little")
    source_name_field = source_payload[NAME_OFFSET:NAME_END]
    source_name = source_name_field.split(b"\0", 1)[0].decode("ascii")
    if source_name != binding.get("source_resource_name"):
        raise ValueError("captured source descriptor name differs from explicit binding")
    if int.from_bytes(source_window[0x38:0x3C], "little") != 4:
        raise ValueError("descriptor3 captured successor boundary does not match descriptor4 index")
    if source_key_u16 != binding.get("source_persistent_key_u16") or source_key_high != 0:
        raise ValueError("source descriptor3 persistent key shape differs from explicit binding")
    if source_scan["reader_key_values_u32"][SOURCE_DESCRIPTOR_ID] != source_key_u16:
        raise ValueError("source descriptor reader key at the descriptor index differs from its payload key")
    if source_prefix_index != binding.get("source_prefix_lookup_index"):
        raise ValueError("source descriptor3 prefix index differs from explicit binding")
    if source_prefix_index != 0:
        raise ValueError("source descriptor3 requires the captured zero prefix-index sentinel")
    if source_payload[0x30:0x38] != b"\0" * 8:
        raise ValueError("source descriptor3 opaque trailing 8-byte window is no longer the captured all-zero value")
    asset = _asset_binding(binding, asset_mapping, asset_mapping_path)
    target_name = asset["target_filename"][:-4]
    encoded_name = target_name.encode("ascii")
    name_capacity = NAME_END - NAME_OFFSET
    if len(encoded_name) >= name_capacity:
        raise ValueError(f"target resource stem must fit in fewer than {name_capacity} bytes")

    source_window_ref = f"{SOURCE_CAPTURE}#/static_equipment_key_windows/entries/{next(i for i,r in enumerate(source_rows) if r.get('index') == SOURCE_DESCRIPTOR_ID)}"
    common = {
        "schema": "aio.cmx2.personnel-static-descriptor3-payload-projection.wave60.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "target_row_registered": False,
        "source_descriptor_id": SOURCE_DESCRIPTOR_ID,
        "source_persistent_key_i16": source_key_u16,
        "source_resource_name": source_name,
        "target_resource_stem": target_name,
        "target_asset": asset,
        "source_window_ref": source_window_ref,
        "evidence": [SOURCE_CAPTURE, HOST_CAPTURE],
        "native_key_reader_scans": {"source": {k: v for k, v in source_scan.items() if k != "reader_key_values_u32"},
                                    "host": {k: v for k, v in host_scan.items() if k != "reader_key_values_u32"}},
        "source_key_present_in_host_reader_domain": source_key_u16 in host_scan["reader_key_values_u32"],
        "source_key_reader_entry": {"index": SOURCE_DESCRIPTOR_ID,
                                     "key_u32": source_scan["reader_key_values_u32"][SOURCE_DESCRIPTOR_ID]},
        "host_reader_key_match_indices_for_source_key": [i for i, k in enumerate(host_scan["reader_key_values_u32"])
                                                          if k == source_key_u16],
        "private_append_plan": None,
    }
    if target_descriptor_id is None:
        return {
            **common,
            "status": "source_and_asset_verified_waiting_for_explicit_native_ids",
            "target_descriptor_id": None,
            "target_persistent_key_i16": None,
            "payload_size_bytes": PAYLOAD_SIZE,
            "payload_hex": None,
            "target_key_reader_semantics": "MOVSX signed WORD compared to DWORD; allowed generated positive keys are 1..0x7fff",
            "allocation_requirements": [
                "Provide a target descriptor index that is actually registered in an extended host table and is unique in its row-index domain.",
                "Provide a positive signed-16 persistent key not present in the complete host key-reader scan domain.",
            ],
            "collision_checks": {"performed": False, "reason": "no target IDs/keys were supplied",
                                 "host_complete_reader_key_scan_checked": True,
                                 "host_reader_rows_checked": host_scan["entry_count"]},
            "limits": [
                "Host reader scans a finite known range, but table extension/allocation is not implemented here.",
                "This inspection emits no payload bytes and makes no runtime registration claim.",
            ],
        }

    if target_descriptor_id < host_scan["entry_count"]:
        raise ValueError("target descriptor ID would overwrite a row in the complete host reader index domain")
    if target_persistent_key in host_scan["reader_key_values_u32"]:
        raise ValueError("target persistent key collides with the complete host reader comparison domain")

    payload = bytearray(source_payload)
    payload[0:4] = target_persistent_key.to_bytes(2, "little") + b"\0\0"
    payload[NAME_OFFSET:NAME_END] = encoded_name + b"\0" * (name_capacity - len(encoded_name))
    if len(payload) != PAYLOAD_SIZE:
        raise AssertionError("descriptor3 target payload has unexpected length")

    private_append_plan = None
    if target_descriptor_id == 137 and target_persistent_key == 151:
        private_append_plan = {
            "plan_kind": "external_private_descriptor_array_copy_then_append",
            "assignment_status": "EXPLICIT_CALLER_SUPPLIED_INDEX_AND_KEY",
            "target_descriptor_id": target_descriptor_id,
            "target_persistent_key_i16": target_persistent_key,
            "index_basis": "append after copying the 137 host reader-observed entries (indexes 0..136)",
            "host_reader_observed_entry_count": host_scan["entry_count"],
            "host_key_151_match_indices": [i for i, key in enumerate(host_scan["reader_key_values_u32"])
                                             if key == target_persistent_key],
            "native_free_slot_claimed": False,
            "native_table_capacity": "UNKNOWN",
            "native_row_registered": False,
            "runtime_ready": False,
            "requires_external_loader_copy_append_and_native_rebase": True,
        }

    return {
        **common,
        "private_append_plan": private_append_plan,
        "status": "explicit_target_payload_built_registration_unverified",
        "target_descriptor_id": target_descriptor_id,
        "target_persistent_key_i16": target_persistent_key,
        "target_key_reader_semantics": "positive signed WORD sign-extends to matching DWORD",
        "target_external_index_allocation": (
            "explicit private copy-then-append plan at first post-scan index; actual loader allocation/rebase is external and not verified"
            if private_append_plan else
            "caller-supplied; native table capacity and append path are not established"
        ),
        "source_resource_name": source_name,
        "target_resource_stem": target_name,
        "target_asset": asset,
        "payload_size_bytes": PAYLOAD_SIZE,
        "payload_hex": payload.hex(),
        "changed_payload_ranges": [
            {"offset": "0x00", "length": 4, "reason": "caller-supplied persistent key encoded as low u16 plus zero high word"},
            {"offset": "0x08", "length": NAME_END - NAME_OFFSET, "reason": "replace source name with exact mapped target MDR stem and NUL padding"},
        ],
        "preserved_payload_ranges": [
            {"offset": "0x04", "length": 4, "meaning": "captured zero prefix-index sentinel copied unchanged"},
            {"offset": "0x30", "length": 8, "meaning": "opaque trailing bytes copied unchanged; captured bytes are all zero"},
        ],
        "collision_checks": {
            "target_descriptor_id_checked_against_complete_host_reader_index_domain": True,
            "target_persistent_key_checked_against_complete_host_reader_comparison_domain": True,
            "host_reader_rows_checked": host_scan["entry_count"],
            "full_native_domain_collision_free": False,
        },
        "limits": [
            "No native capacity, allocator, or table append is established; the checked 137-row range is the complete captured serialization-reader domain, not a capacity claim.",
            "This emits one 0x38-byte payload only. It does not allocate the preceding external row index, register it, or wire appearance-result selection.",
            "The copied +0x30..+0x37 condition bytes are retained as opaque source bytes; full personnel/profile compatibility is not claimed.",
            "The 0x38-byte payload geometry is captured, but physical table-row origin and complete semantics of the trailing 8-byte view remain unknown. The +0x04 prefix index is constrained to the observed zero sentinel.",
            *(["Index 137/key 151 are an explicit private copy-then-append assignment, not an original native free slot; external loader insertion and native rebase remain unverified."] if private_append_plan else []),
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--bindings", type=Path)
    parser.add_argument("--asset-mapping", type=Path)
    parser.add_argument("--target-descriptor-id", type=int)
    parser.add_argument("--target-persistent-key", type=int)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_descriptor3_payload(
        args.root,
        target_descriptor_id=args.target_descriptor_id,
        target_persistent_key=args.target_persistent_key,
        bindings_path=args.bindings,
        asset_mapping_path=args.asset_mapping,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")
    print(f"descriptor3 status={result['status']}; target row not registered; runtime_ready=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
