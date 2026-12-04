#!/usr/bin/env python3
"""Export exact per-record CMBS rigid material/tag context from selected MDRs.

This is a source-side inspection export, not a rendering or host conversion
profile. It reads only exact selected BRZ entries already present in the asset
report and source manifest, then uses the existing native rigid parser.

Each component carries the serialized ``base.string_0`` label and the exact
triangle-index and vertex counts read from the same record, so a material row
can be traced to a named, face-bearing component without inferring a runtime
draw or substituting a texture.
"""

from __future__ import annotations

import argparse
import json
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from build_resource_manifest import index_archive
from parse_mdr_native_strings import CMBS_RIGID_PROFILE, NativeReadError, parse


AIO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ASSET_REPORT = AIO_ROOT / ".tmp/porting-wave29-integrated-v2/cmbs_to_cmsf2/assets/vehicle_assets.json"
DEFAULT_SOURCE_MANIFEST = AIO_ROOT / "db/derived/resource_manifests/cmbs_to_cmsf2.json"
DEFAULT_OUTPUT = AIO_ROOT / "db/derived/material_contexts/cmbs_material_contexts.json"
UNCOLLECTED_STATUSES = {
    "MATERIAL_BITMAP_MISSING",
    "NATIVE_RIGID_PARSE_OR_MATERIAL_UNRESOLVED",
}


def read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as stream:
        return json.load(stream)


def _normalized_virtual_path(value: str) -> str:
    return "/".join(part for part in value.replace("\\", "/").split("/") if part).casefold()


def _trace_by_path(parsed: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for item in parsed.get("read_trace", []):
        path = item.get("field_path")
        if isinstance(path, str):
            result[path] = item
    return result


def _span(payload: bytes, entry: dict[str, Any], *, exact_length: int | None = None) -> dict[str, Any]:
    start = int(entry["start_offset"])
    end = int(entry["end_offset"])
    width = end - start
    if start < 0 or end < start or end > len(payload):
        raise ValueError(f"invalid parser span {entry.get('field_path')}: 0x{start:x}..0x{end:x}")
    if exact_length is not None and width != exact_length:
        raise ValueError(f"unexpected {entry.get('field_path')} width {width}, expected {exact_length}")
    return {"offset": start, "length": width, "raw_hex": payload[start:end].hex(), "reader_detail": entry.get("detail", "")}


def _component_context(
    payload: bytes,
    parsed: dict[str, Any],
    record: dict[str, Any],
    source_entry_offset: int,
) -> dict[str, Any]:
    index = int(record["index"])
    prefix = f"record[{index}]"
    trace = _trace_by_path(parsed)
    scalar_path = prefix + ".rigid.scalar12"
    # The shared structural parser consumes these 48 bytes with take() but
    # does not add a read_trace mark. The immediately following u16 string
    # length prefix is marked in native_string_fields, so its start provides
    # the exact stream boundary after this fixed-width read.
    material_field = next((
        field for field in parsed.get("native_string_fields", [])
        if field.get("field_path") == prefix + ".rigid.string_1"
    ), None)
    if material_field is None:
        raise ValueError(f"missing parser string boundary after {scalar_path}")
    scalar_start = int(material_field["length_prefix_offset"]) - 12 * 4
    if scalar_start < 0 or scalar_start + 12 * 4 > len(payload):
        raise ValueError(f"invalid derived parser boundary for {scalar_path}")
    scalar = {
        "offset": scalar_start,
        "length": 12 * 4,
        "raw_hex": payload[scalar_start:scalar_start + 12 * 4].hex(),
        "reader_detail": "12*4-byte native read immediately before rigid.string_1 u16 prefix",
    }
    tag_offset = scalar["offset"] + 11 * 4
    tag_raw = payload[tag_offset:tag_offset + 4]
    if len(tag_raw) != 4:
        raise ValueError(f"truncated component tag at payload offset 0x{tag_offset:x}")

    string_fields = []
    for field in parsed.get("native_string_fields", []):
        field_path = field.get("field_path", "")
        if not field_path.startswith(prefix + "."):
            continue
        start = int(field["length_prefix_offset"])
        end = int(field["stream_bytes_offset"]) + int(field["declared_byte_length"])
        if start < 0 or end < start or end > len(payload):
            raise ValueError(f"invalid serialized string span {field_path}")
        string_fields.append({
            "field_path": field_path,
            "payload_relative_length_prefix_offset": start,
            "archive_file_length_prefix_offset": source_entry_offset + start,
            "length_prefix_bytes": int(field["length_prefix_bytes"]),
            "declared_byte_length": int(field["declared_byte_length"]),
            "payload_relative_bytes_offset": int(field["stream_bytes_offset"]),
            "archive_file_bytes_offset": source_entry_offset + int(field["stream_bytes_offset"]),
            "serialized_raw_hex": payload[start:end].hex(),
            "native_value_display": field.get("native_value_display"),
            "encoding": field.get("encoding"),
            "native_appended_chunk_lengths": field.get("native_appended_chunk_lengths", []),
            "native_truncated_by_embedded_nul": bool(field.get("native_truncated_by_embedded_nul", False)),
            "semantic_role": field.get("semantic_role"),
        })

    shape_fields = {}
    for suffix in ("base.shape", "rigid.shape"):
        field_path = prefix + "." + suffix
        entry = trace.get(field_path)
        if entry is None:
            raise ValueError(f"missing exact parser trace span {field_path}")
        span = _span(payload, entry)
        if not span["length"]:
            raise ValueError(f"empty shape span {field_path}")
        span.update({
            "archive_file_offset": source_entry_offset + span["offset"],
            "opaque_leading_u8": payload[span["offset"]],
            "opaque_leading_u8_hex": payload[span["offset"]:span["offset"] + 1].hex(),
        })
        shape_fields[suffix] = span

    base_entry = trace.get(prefix + ".base")
    if base_entry is None:
        raise ValueError(f"missing exact parser trace span {prefix}.base")
    base_start = int(base_entry["start_offset"])
    base_flag = payload[base_start:base_start + 1]
    if len(base_flag) != 1:
        raise ValueError(f"missing serialized base flag at 0x{base_start:x}")

    # The component label (base.string_0) and the geometry counts are record
    # data, not inferred names: the label is the string the reader stores at
    # object+0x04, and the counts are the exact serialized vector lengths.
    base_label = next((field for field in string_fields
                       if field["field_path"] == prefix + ".base.string_0"), None)
    if "base_u16_vector_count" not in record:
        raise ValueError(f"{prefix} lacks the parser base vector counts")
    index_count = int(record["base_u16_vector_count"])
    max_index = None
    if index_count:
        index_entry = trace.get(prefix + ".base.u16_vector.count")
        if index_entry is None:
            raise ValueError(f"missing parser trace span {prefix}.base.u16_vector.count")
        data_start = int(index_entry["end_offset"])
        data_end = data_start + index_count * 2
        if data_end > len(payload):
            raise ValueError(f"truncated base u16 vector for {prefix}")
        max_index = max(struct.unpack("<%dH" % index_count, payload[data_start:data_end]))
    vertex_dword_count = int(record["u32_vector_count"])
    vertex_count = vertex_dword_count // 3 if vertex_dword_count % 3 == 0 else None
    triangle_count = index_count // 3 if index_count % 3 == 0 else None
    indices_within_vertices = (max_index is not None and vertex_count is not None
                               and max_index < vertex_count)

    scalar_words = [payload[scalar["offset"] + i * 4:scalar["offset"] + (i + 1) * 4].hex() for i in range(12)]
    return {
        "record_index": index,
        "payload_relative_record_start": int(record["start_offset"]),
        "payload_relative_record_end": int(record["end_offset"]),
        "component_tag": {
            "object_relative_offset": "0x314",
            "serialization_block": scalar_path,
            "payload_relative_offset": tag_offset,
            "archive_file_offset": source_entry_offset + tag_offset,
            "width_bytes": 4,
            "raw_hex": tag_raw.hex(),
            "decoded_signed_i32": struct.unpack("<i", tag_raw)[0],
            "native_use": "FUN_00640A70 compares the DWORD at object+0x314 as an integer selector value.",
            "semantic_label": "UNKNOWN; captured as native component tag/selector value only",
        },
        "scalar12_raw": {
            "payload_relative_offset": scalar["offset"],
            "archive_file_offset": source_entry_offset + scalar["offset"],
            "length_bytes": scalar["length"],
            "raw_hex": scalar["raw_hex"],
            "slot_width_bytes": 4,
            "slots_0_to_10_native_read_as": "f32",
            "slot_11_native_read_as": "DWORD component selector/tag",
            "slot_raw_hex": scalar_words,
        },
        "opaque_flags_and_shapes": {
            "base_flag_u8": {
                "payload_relative_offset": base_start,
                "archive_file_offset": source_entry_offset + base_start,
                "width_bytes": 1,
                "raw_hex": base_flag.hex(),
                "value_u8": base_flag[0],
                "semantic_label": "UNKNOWN",
            },
            "shape_spans": shape_fields,
        },
        "serialized_strings": string_fields,
        "serialized_base_label": {
            "field_path": base_label["field_path"] if base_label else None,
            "native_value_display": (base_label.get("native_value_display")
                                     if base_label else None),
            "semantic_scope": ("serialized base.string_0; the artifact's own component "
                               "label, never a file name"),
        },
        "geometry": {
            "triangle_index_count": index_count,
            "triangle_count": triangle_count,
            "max_triangle_index": max_index,
            "vertex_float_dword_count": vertex_dword_count,
            "vertex_count": vertex_count,
            "per_vertex_u16_count": int(record.get("u16_vector_count") or 0),
            "indices_within_vertex_array": indices_within_vertices,
            "faces_reference_this_record": bool(triangle_count and indices_within_vertices),
            "scope": ("serialized counts and exact index values; not a runtime draw claim"),
        },
        "material_fields": [
            {
                "field_path": field["field_path"],
                "payload_relative_length_prefix_offset": field["payload_relative_length_prefix_offset"],
                "archive_file_length_prefix_offset": field["archive_file_length_prefix_offset"],
                "payload_relative_bytes_offset": field["payload_relative_bytes_offset"],
                "archive_file_bytes_offset": field["archive_file_bytes_offset"],
                "declared_byte_length": field["declared_byte_length"],
                "native_value_display": field["native_value_display"],
                "semantic_role": field["semantic_role"],
            }
            for field in string_fields
            if field["field_path"].endswith(".rigid.string_1")
        ],
        "selection_context": {
            "context_required": True,
            "rule_evidence": "source /cmbs_unpacked.exe FUN_00640A70 @ 0x00640A70",
            "selector_minus_1": "writes this component's object+0x314 value into the caller selector cell (or 1 if the component object pointer is null), then continues",
            "selector_minus_2": "wildcard; continues regardless of component tag",
            "concrete_selector": "continues only when equal to object+0x314 (or default 1 if object pointer is null); otherwise returns before bitmap lookup",
            "upstream_selector_for_this_asset": "UNKNOWN; the caller context for this model/record was not reconstructed",
            "active_or_unreachable": "NOT_INFERRED_FROM_SERIALIZED_TAG",
        },
    }


def evaluate_component_guard(serialized_tag: int, incoming_tag: int) -> dict[str, Any]:
    """Evaluate the observed FUN_00640A70 selector branch for a non-null owner."""
    if type(serialized_tag) is not int or not -(1 << 31) <= serialized_tag < (1 << 31):
        raise ValueError("serialized_tag must be a signed 32-bit integer")
    if type(incoming_tag) is not int or not -(1 << 31) <= incoming_tag < (1 << 31):
        raise ValueError("incoming_tag must be a signed 32-bit integer")
    if incoming_tag == -1:
        return {"eligible": True, "outgoing_tag": serialized_tag, "reason": "minus-one resolves to this component's serialized tag"}
    if incoming_tag == -2:
        return {"eligible": True, "outgoing_tag": -2, "reason": "minus-two wildcard continues unchanged"}
    if incoming_tag == serialized_tag:
        return {"eligible": True, "outgoing_tag": incoming_tag, "reason": "concrete selector equals this component tag"}
    return {"eligible": False, "outgoing_tag": incoming_tag, "reason": "concrete selector differs; native consumer returns before bitmap lookup"}


def analyze_material_contexts(
    payload: bytes,
    sample_entry: dict[str, Any],
    parsed_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return exact per-record context from an already-read, structurally parsed CMBS MDR.

    Supplying ``parsed_report`` lets the resource materializer reuse its parser
    output without parsing the same payload a second time.
    """
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    if not isinstance(sample_entry, dict):
        raise TypeError("sample_entry must be a mapping")
    entry_offset = sample_entry.get("offset")
    if type(entry_offset) is not int or entry_offset < 0:
        raise ValueError("sample_entry.offset must be a non-negative integer")
    parsed = parsed_report
    if parsed is None:
        parsed = parse(payload, "CMBS", CMBS_RIGID_PROFILE, sample_entry)
    if parsed.get("source_title") != "CMBS" or parsed.get("format_profile") != CMBS_RIGID_PROFILE:
        raise ValueError("parsed_report must describe the CMBS native rigid structural profile")
    trace = parsed.get("read_trace")
    records = parsed.get("parsed_records")
    if not isinstance(trace, list) or not trace or not isinstance(records, list):
        raise ValueError("parsed_report is missing read_trace or parsed_records")
    consumed = int(trace[-1]["end_offset"])
    if consumed != len(payload):
        raise NativeReadError(f"{sample_entry.get('filename')}: parser ended at 0x{consumed:x}, payload is 0x{len(payload):x} bytes")
    components = [_component_context(payload, parsed, record, entry_offset) for record in records]
    for component in components:
        tag = component["component_tag"]["decoded_signed_i32"]
        component["selector_evaluation_examples"] = {
            "minus_one": evaluate_component_guard(tag, -1),
            "minus_two": evaluate_component_guard(tag, -2),
            "equal_concrete": evaluate_component_guard(tag, tag),
            "concrete_one": evaluate_component_guard(tag, 1),
        }
    return {
        "source_filename": sample_entry.get("filename"),
        "source_archive": sample_entry.get("archive"),
        "source_archive_path": sample_entry.get("archive_path"),
        "source_virtual_path": sample_entry.get("virtual_path"),
        "source_entry_offset": entry_offset,
        "source_entry_size": len(payload),
        "native_profile": CMBS_RIGID_PROFILE,
        "native_parse_eof_offset": consumed,
        "outer_record_count": int(parsed["outer_record_count"]),
        "components": components,
        "geometry_interpretation": {
            "triangle_index_vector": "base u16 vector -> object+0x120",
            "vertex_vector": "rigid u32 vector -> object+0x38c, three binary32 per vertex",
            "per_vertex_u16_vector": "rigid u16 vector -> object+0x398",
            "consumer_evidence": [
                "FUN_0061A670 @0x0061A670: 0x0061A70E LEA ECX,[EBX+0x120]; "
                "0x0061A720 LEA EAX,[EDI+EDI*0x1] then CALL [EDX+0x4] reads count*2 bytes "
                "into object+0x120; 0x0061A73F LEA ECX,[EBX+0x12c] reads count*4 bytes.",
                "FUN_0061BA80 @0x0061BA80: 0x0061BB15 LEA EBX,[EBP+0x38c] with "
                "0x0061BB36 LEA EAX,[ESI*0x4] (count*4 bytes); 0x0061BB57 "
                "LEA ECX,[EBP+0x398] with 0x0061BB69 LEA EAX,[ESI+ESI*0x1] "
                "(count*2 bytes).",
                "FUN_0061BA60 @0x0061BA60 passes object+0x38c as the vertex argument to "
                "FUN_0061A2F0 @0x0061A2F0, which reads indices from object+0x120 "
                "(0x0061A3A3..0x0061A3B5) in three-index steps (0x0061A5E9 ADD EDI,0x3) "
                "and scales each index by three floats before the MOVSS reads "
                "(0x0061A3D9 LEA EAX,[EAX+EAX*0x2]; 0x0061A3DC MOVSS XMM0,[ECX+EAX*0x4]).",
            ],
            "per_record_check": (
                "the exact index values are read from the payload; "
                "indices_within_vertex_array is true only when the serialized index "
                "count is a multiple of three and every index is below vertex_count "
                "(rigid u32 count / 3), so no cross-record assumption is made"),
            "scope": ("structure and face-reference data only; it does not prove that a "
                      "renderer selects or draws the record at runtime, and it is not a "
                      "material or texture claim"),
        },
        "component_label_interpretation": {
            "field": "base.string_0",
            "reader": "FUN_0061A670 @0x0061A670 copies the string to object+0x04 "
                      "(0x0061A6EA LEA EAX,[EBX+0x4]; 0x0061A6F0 CALL FUN_006E3D70)",
            "scope": ("published as the artifact's own component label so a material "
                      "field can be traced to a named component; the CMBS consumer role "
                      "of object+0x04 is not established and the value is never treated "
                      "as a file name"),
        },
        "active_components_claimed": False,
        "runtime_ready": False,
    }


def _verify_selected_entry(selected: dict[str, Any], indexed: dict[str, dict[str, Any]]) -> None:
    archive_path = str(Path(selected["archive_path"]).resolve()).casefold()
    archive = indexed.get(archive_path)
    if archive is None:
        raise ValueError(f"selected archive not present in source manifest: {selected['archive_path']}")
    wanted_path = _normalized_virtual_path(str(selected["virtual_path"]))
    matches = [
        item for item in archive["entries"]
        if _normalized_virtual_path(item["virtual_path"]) == wanted_path
        and int(item["offset"]) == int(selected["offset"])
        and int(item["size"]) == int(selected["size"])
    ]
    if len(matches) != 1:
        raise ValueError(f"selected exact TOC entry mismatch for {selected.get('filename')}: {len(matches)} matches")


def export_contexts(asset_report_path: Path, manifest_path: Path, output_path: Path) -> dict[str, Any]:
    asset_report = read_json(asset_report_path)
    manifest = read_json(manifest_path)
    if asset_report.get("schema") != "aio.cmbs.vehicle-assets.v1":
        raise ValueError("expected aio.cmbs.vehicle-assets.v1 asset report")
    if manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or manifest.get("source_title") != "CMBS":
        raise ValueError("expected the native-source CMBS resource manifest")

    indexed_archives: dict[str, dict[str, Any]] = {}
    archive_summaries = []
    for info in manifest.get("archives_indexed", []):
        archive = index_archive(Path(info["archive_path"]))
        key = str(Path(archive["archive_path"]).resolve()).casefold()
        indexed_archives[key] = archive
        archive_summaries.append({
            "archive": archive["archive"],
            "archive_path": archive["archive_path"],
            "toc_entry_count": archive["entry_count"],
        })
    if not indexed_archives:
        raise ValueError("source archive set is empty")

    selected_models = [
        item for item in asset_report.get("models", [])
        if item.get("status") in UNCOLLECTED_STATUSES
    ]
    if not selected_models:
        raise ValueError("asset report contains no uncollected material-context models")

    models = []
    for item in selected_models:
        selected = item.get("source_entry")
        if not isinstance(selected, dict):
            raise ValueError(f"missing exact source_entry for {item.get('source_filename')}")
        _verify_selected_entry(selected, indexed_archives)
        entry_offset = int(selected["offset"])
        entry_size = int(selected["size"])
        if entry_offset < 0 or entry_size <= 0:
            raise ValueError(f"invalid exact source range for {selected.get('filename')}")
        with Path(selected["archive_path"]).open("rb") as stream:
            stream.seek(entry_offset)
            payload = stream.read(entry_size)
        if len(payload) != entry_size:
            raise ValueError(f"short exact BRZ entry read for {selected.get('filename')}")
        parsed = parse(payload, "CMBS", CMBS_RIGID_PROFILE, selected)
        analyzed = analyze_material_contexts(payload, selected, parsed)
        consumed = analyzed["native_parse_eof_offset"]
        models.append({
            "source_asset_report_status": item["status"],
            "source_report_reason": item.get("reason"),
            "source_filename": selected["filename"],
            "source_archive": selected["archive"],
            "source_archive_path": selected["archive_path"],
            "source_virtual_path": selected["virtual_path"],
            "source_entry_offset": entry_offset,
            "source_entry_size": entry_size,
            "uncollected_dependency_summary": item.get("missing_native_index_0", item.get("unresolved_materials", [])),
            **analyzed,
        })

    status_counts = Counter(model["source_asset_report_status"] for model in models)
    component_count = sum(len(model["components"]) for model in models)
    result = {
        "schema": "aio.cmbs.material-contexts.source-capture.v1",
        "source_asset_report": str(asset_report_path),
        "source_manifest": str(manifest_path),
        "native_evidence": {
            "source_reader": "/cmbs_unpacked.exe FUN_0061BA80 @ 0x0061BA80; scalar helper FUN_00610C60 @ 0x00610C60",
            "host_reader_comparison": "/CM Shock Force 2.exe FUN_00614B50 @ 0x00614B50; scalar helper FUN_00609D90 @ 0x00609D90",
            "selector_consumer": "/cmbs_unpacked.exe FUN_00640A70 @ 0x00640A70",
            "reader_layout_report": "analysis/cmbs_host_mdr_reader_comparison.md",
            "consumer_trace_report": "analysis/cmbs_mdr_material_consumer_trace.md",
            "coordinate_note": "Stream/payload offsets are relative to the exact MDR entry; archive_file offsets add the BRZ entry offset. Object offsets are separate native in-memory coordinates.",
        },
        "serialization_layout": {
            "object_relative_scalar_block_offset": "0x2e8",
            "scalar_block_length_bytes": 48,
            "scalar_slots_0_to_10": {"width_bytes": 4, "native_read_type": "f32"},
            "scalar_slot_11": {"width_bytes": 4, "native_read_type": "DWORD", "object_relative_offset": "0x314", "consumer_use": "integer selector/tag comparison"},
            "serialized_block_order": "FUN_0061BA80 reads the 12-slot block through FUN_00610C60, then reads rigid.string_1 at object+0x2d0; these object offsets are not stream-order coordinates.",
            "shape_capture": "Stores exact parser-defined base.shape and rigid.shape byte spans, including their leading u8; no semantic name is assigned to flags.",
        },
        "selector_rule": {
            "source_program": "/cmbs_unpacked.exe",
            "function": "FUN_00640A70 @ 0x00640A70",
            "serialized_selector_object_offset": "0x314",
            "minus_1": "resolve selector cell to this component's tag, or 1 if owning object pointer is null; proceed",
            "minus_2": "wildcard proceed",
            "concrete": "proceed only when selector equals this component tag, or default 1 for null owner; mismatch early-returns before texture candidate lookup",
            "upstream_input_context": "UNKNOWN / context required; no selector is assumed for a captured model",
            "wrapper_context_seen": "FUN_00640C60 passes concrete selector 1 when that wrapper is used; upstream reachability and association with these 25 assets are not established",
        },
        "summary": {
            "models_exported": len(models),
            "model_status_counts": dict(status_counts),
            "serialized_components_exported": component_count,
            "source_archives_toc_verified": len(archive_summaries),
            "runtime_ready": False,
            "active_components_claimed": False,
        },
        "source_archives_toc_verified": archive_summaries,
        "models": models,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asset-report", type=Path, default=DEFAULT_ASSET_REPORT)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_SOURCE_MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    try:
        result = export_contexts(args.asset_report, args.manifest, args.output)
    except (OSError, ValueError, KeyError, TypeError, NativeReadError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    print(json.dumps({"output": str(args.output), **result["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
