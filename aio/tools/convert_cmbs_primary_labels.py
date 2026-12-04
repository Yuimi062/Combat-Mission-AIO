#!/usr/bin/env python3
"""Prepare primary label fields from paired native formatters and raw Name blocks.

Names are routed into the host Name domain: a source text the host already
carries at a proven complete-block match uses that existing host ordinal, and
only a text the host dictionary lacks falls back to the prepared appended
namespace (then listed in ``required_appended_name_indices`` for packaging).
The adjacent integer is the signed decimal prefix consumed by the formatter,
not another Name index.  No primary identities, complete records or runtime
bindings are produced.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

from materialize_cmbs_names import AIO_ROOT, build_name_namespace


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _consumers(native: dict, role: str) -> dict:
    source = role == "source"
    expected_program = "cmbs_unpacked.exe" if source else "CM Shock Force 2.exe"
    if native.get("program") != expected_program:
        raise ValueError(f"Unexpected native primary label program: {role}")
    entries = ("005bf5f0", "005bdaa0") if source else ("005b9350", "005b7900")
    witnesses = {
        "source": {"005bf5f0": {"005bf63c": "MOV EDI,dword ptr [EBX + 0xbfa8bc]",
                                  "005bf71e": "MOV EDI,dword ptr [EBX + 0xbfa8c4]"},
                   "005bdaa0": {"005bdb3a": "MOV EBX,dword ptr [EBX + 0xbfa8bc]",
                                  "005bdac6": "CMP dword ptr [EBX + 0xbfa8c0],0x0",
                                  "005bdae4": "PUSH dword ptr [EBX + 0xbfa8c0]"}},
        "target": {"005b9350": {"005b939b": "MOV EDI,dword ptr [EBX + 0xbf3d4c]",
                                  "005b947d": "MOV EDI,dword ptr [EBX + 0xbf3d54]"},
                   "005b7900": {"005b7990": "MOV EBX,dword ptr [ESI + 0xbf3d4c]",
                                  "005b7923": "CMP dword ptr [ESI + 0xbf3d50],0x0",
                                  "005b7941": "PUSH dword ptr [ESI + 0xbf3d50]"}},
    }
    domain = native["primary_physical_row0_references"]
    functions = domain["reference_functions"]["functions"]
    result = {}
    for entry in entries:
        found = [function for function in functions if function.get("entry") == entry]
        if len(found) != 1 or found[0].get("listing_truncated") is not False or found[0].get("decompile_completed") is not True:
            raise ValueError(f"Incomplete native primary label consumer: {role}:{entry}")
        function = found[0]
        instructions = {item["address"]: item["text"] for item in function["listing"]}
        for address, text in witnesses[role][entry].items():
            if instructions.get(address) != text:
                raise ValueError(f"Primary label field witness changed: {role}:{address}")
        if not any("0x656d616e" in text for text in instructions.values()):
            raise ValueError(f"Native formatter does not expose the captured name group key: {role}")
        result[entry] = function
    return {"program": "cmbs_unpacked.exe" if source else "CM Shock Force 2.exe",
            "functions": result, "primary_name_offsets_bytes": [0xC, 0x14],
            "decimal_prefix_offset_bytes": 0x10,
            "decimal_prefix_semantics": "signed integer; values below 1 omit the prefix; positive values use _itoa base 10",
            "receiver_selection": "secondary row when nonzero, otherwise primary row; source object +0x68/+0x64, host +0x60/+0x5C"}


def build_labels(source_path: Path, target_path: Path, root: Path = AIO_ROOT) -> dict:
    namespace, _ = build_name_namespace(root)
    names = {entry["source_index"]: entry for entry in namespace["entries"]}
    captures = {"source": _read(source_path), "target": _read(target_path)}
    evidence = {role: _consumers(native, role) for role, native in captures.items()}
    geometries = {"source": (0xBFA8B0, 0x2D8, 56), "target": (0xBF3D40, 0x200, 118)}
    for role, (base, stride, count) in geometries.items():
        domain = captures[role]["primary_native_key_reader_rows"]
        if (int(domain["row_base"], 16) != base or domain["row_stride_bytes"] != stride
                or domain["reader_entry_count"] != count or len(domain["entries"]) != count):
            raise ValueError(f"Unexpected native primary geometry: {role}")
    projections, unresolved = [], []
    required_appended: set = set()
    required_appended_sources: dict = {}
    counts = {"name_fields_remapped": 0, "zero_name_fields_preserved": 0,
              "negative_name_fallback_fields_preserved": 0, "decimal_prefix_fields_copied": 0,
              "name_fields_existing_host_slot": 0, "name_fields_appended_slot": 0}
    base, stride, count = geometries["source"]
    for index, row in enumerate(captures["source"]["primary_native_key_reader_rows"]["entries"]):
        raw = bytes.fromhex(row["raw_hex"])
        if (row["index"] != index or row["status"] != "captured" or len(raw) != stride
                or int(row["address"], 16) != base + index * stride):
            raise ValueError(f"Missing source primary record: {index}")
        fields = []
        for offset in (0xC, 0x10, 0x14):
            original = raw[offset:offset + 4]
            value = int.from_bytes(original, "little")
            field = {"source_offset_bytes": offset, "target_offset_bytes": offset,
                     "width_bytes": 4, "source_raw_hex": original.hex(), "source_value_u32": value}
            if offset == 0x10:
                field.update({"planned_host_raw_hex": original.hex(),
                              "value_domain": "signed_decimal_display_prefix", "status": "NATIVE_INTEGER_PREFIX_COPIED"})
                counts["decimal_prefix_fields_copied"] += 1
            elif value >= 0x80000000:
                field.update({"planned_host_raw_hex": original.hex(), "prepared_host_name_index": None,
                              "value_domain": "native_negative_Name_fallback", "status": "NEGATIVE_NAME_FALLBACK_PRESERVED"})
                counts["negative_name_fallback_fields_preserved"] += 1
            elif value in names:
                entry = names[value]
                # The host already carries most of these strings in its own Name section.  The
                # prepared namespace proves that with a complete raw Name-block match, so the
                # field can point at the host slot it already has instead of forcing a new
                # appended ordinal (which is what left names.brz without the extension these
                # rows need).  Only a text the host dictionary does not carry needs the appended
                # slot, and that is collected below so the packaging step can close it.
                existing = entry.get("existing_host_name_index")
                basis = entry.get("existing_host_name_match_basis") or ""
                prepared = entry.get("prepared_host_index")
                if existing is not None and str(basis).startswith("COMPLETE_RAW_NAME_BLOCK"):
                    host_index, route = existing, "existing_host_name_slot"
                    counts["name_fields_existing_host_slot"] += 1
                elif value == 0:
                    # Source Name 0 is the sentinel and the namespace keeps its prepared
                    # slot at 0; write the zero explicitly so a "zero preserved" label can
                    # never sit on a non-zero reserved slot.
                    host_index, route = 0, "zero_preserved"
                else:
                    host_index, route = prepared, "name_namespace_prepared_index"
                    counts["name_fields_appended_slot"] += 1
                    required_appended.add(prepared)
                    required_appended_sources[prepared] = entry["source_text"]
                field.update({"planned_host_raw_hex": struct.pack("<I", host_index).hex(),
                              "prepared_host_name_index": host_index, "source_text": entry["source_text"],
                              "name_route": route,
                              "existing_host_name_index": existing,
                              "prepared_host_index": prepared,
                              "value_domain": "Name_ordinal_in_prepared_resource",
                              "name_namespace_ref": f"mappings/name_namespace.json#/entries/{value}",
                              "status": "ZERO_NAME_PRESERVED" if value == 0 else "PREPARED_NAME_NAMESPACE_BOUND"})
                counts["zero_name_fields_preserved" if value == 0 else "name_fields_remapped"] += 1
            else:
                unresolved.append({"source_primary_index": index, "source_offset_bytes": offset,
                                   "source_name_index": value, "reason": "outside_captured_Name_namespace"})
                continue
            fields.append(field)
        projections.append({"source_primary_index": index, "source_reader_key_u32": row["reader_key_dword_u32"],
                            "target_primary_index": None, "fields": fields})
    return {"schema": "aio.primary-label-field-bindings.v1", "source_title": "CMBS", "target_title": "CMSF2",
            "runtime_ready": False, "identity_mapping_status": "unmapped", "complete_host_primary_records_emitted": 0,
            "source_capture_stage": "static_image_capture_not_reconstructed_native_initialization",
            "target_stage": "planned_host_fields_not_applied", "native_evidence": evidence,
            "source_native_capture_ref": str(source_path), "target_native_capture_ref": str(target_path),
            "name_namespace_summary": namespace["summary"], "primary_field_projections": projections,
            "unresolved": unresolved,
            "required_appended_name_indices": sorted(required_appended),
            "required_appended_names": [
                {"prepared_host_index": index, "source_text": required_appended_sources[index]}
                for index in sorted(required_appended)],
            "name_dependency_scope": ("every primary +0x0C/+0x14 Name value that has no complete host "
                                      "block is listed here; the packaging step must carry exactly these "
                                      "appended ordinals, so a declared requirement can never point at a "
                                      "resource that does not contain the string"),
            "limits": ["A field bound to an existing host slot needs no appended string; only the ordinals "
                       "listed in required_appended_name_indices need the prepared resource loaded.",
                       "The integer prefix is not a Name index and is never remapped through the dictionary.",
                       "Raw field conversion does not reconstruct inheritance, primary identity, native initialization or serialization.",
                       "Formatter evidence does not approve all other consumers or a complete runnable unit."],
            "summary": {"source_primary_rows": len(projections), "fields_prepared": sum(len(row["fields"]) for row in projections),
                        "unresolved_name_fields": len(unresolved), **counts}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-native", type=Path, default=AIO_ROOT / "analysis/porting_wave55_native_cmbs.json")
    parser.add_argument("--target-native", type=Path, default=AIO_ROOT / "analysis/porting_wave55_native_cmsf2.json")
    parser.add_argument("--repo-root", type=Path, default=AIO_ROOT)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = build_labels(args.source_native, args.target_native, args.repo_root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
