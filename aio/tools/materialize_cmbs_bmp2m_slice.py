#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Materialize the manifest-backed CMBS BMP-2M model/material slice.

The tool only writes to a caller-selected new directory. It extracts exact
BRZ entries from the current resource manifest and rewrites the verified
rigid.string_1 values in BMP-2M base/LOD MDR streams. All other MDR bytes are
copied unchanged. This is a structural/source-data slice, not a claim of
runtime compatibility with CMSF2.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple


TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))
from brz_tool import parse_brz_toc  # noqa: E402
from parse_mdr_native_strings import CMBS_PROFILE, NativeReadError, parse as parse_mdr  # noqa: E402


OWNER = "vehicle:cmbs:50"
MATERIAL_RELATION = "MDR_STRING_1_TO_NATIVE_BASE_BITMAP_LOOKUP"
PREFIX = "aio_cmbs_"
SAFE_STEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]*\Z")
STRING_FIELD = re.compile(r"record\[(\d+)\]\.rigid\.string_1\Z")


def read_json(path: Path) -> Dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("manifest root must be an object")
    return value


def toc_entries_from_index(archive: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Convert an ``index_archive()`` result into the BRZ TOC row shape.

    ``exact_entry_bytes`` matches on the raw ``(name, dir)`` split the archive
    reader produces, so the same split is reconstructed here. Callers that
    already indexed an archive can seed their TOC cache with this instead of
    parsing the same table a second time.
    """
    rows: List[Dict[str, Any]] = []
    for entry in archive["entries"]:
        name = str(entry["filename"])
        virtual_path = str(entry["virtual_path"])
        suffix = "/" + name
        directory = virtual_path[:-len(suffix)] if virtual_path.endswith(suffix) else ""
        rows.append({"name": name, "dir": directory,
                     "offset": int(entry["offset"]), "size": int(entry["size"])})
    return rows


def _resolve_entry(match: Dict[str, Any], toc_cache: Dict[str, List[Dict[str, Any]]]) -> Tuple[Path, int, int]:
    """Validate one manifest match against the archive TOC it came from."""
    archive_path = Path(str(match.get("archive_path", "")))
    if not archive_path.is_file():
        raise ValueError(f"source archive is unavailable: {archive_path}")
    resolved_key = str(archive_path.resolve()).casefold()
    if resolved_key not in toc_cache:
        with archive_path.open("rb") as stream:
            _, _, _, entries = parse_brz_toc(stream)
        toc_cache[resolved_key] = entries
    filename = str(match.get("filename", ""))
    virtual_path = str(match.get("virtual_path", ""))
    offset = int(match["offset"])
    size = int(match["size"])
    if offset < 0 or size <= 0:
        raise ValueError(f"invalid source entry offset/size for {filename}")
    matches = [entry for entry in toc_cache[resolved_key]
               if entry["name"] == filename
               and "/".join(part for part in (str(entry.get("dir", "")).replace("\\", "/"), entry["name"]) if part) == virtual_path
               and int(entry["offset"]) == offset
               and int(entry["size"]) == size]
    if len(matches) != 1:
        raise ValueError(f"manifest entry does not uniquely match current BRZ TOC: {archive_path} :: {virtual_path}")
    return archive_path, offset, size


COPY_CHUNK_BYTES = 1 << 20


def copy_entry_to(match: Dict[str, Any], target: Path,
                  toc_cache: Dict[str, List[Dict[str, Any]]]) -> int:
    """Copy one validated archive entry to ``target`` in bounded chunks.

    Same TOC validation as ``exact_entry_bytes``; the payload is never held in
    memory, so large textures and models do not become resident. Returns the
    copied byte count.
    """
    archive_path, offset, size = _resolve_entry(match, toc_cache)
    written = 0
    with archive_path.open("rb") as source, target.open("wb") as sink:
        source.seek(offset)
        while written < size:
            chunk = source.read(min(COPY_CHUNK_BYTES, size - written))
            if not chunk:
                raise ValueError(f"short exact read for {archive_path} : {match.get('virtual_path')}")
            sink.write(chunk)
            written += len(chunk)
    return written


def exact_entry_bytes(match: Dict[str, Any], toc_cache: Dict[str, List[Dict[str, Any]]]) -> bytes:
    archive_path, offset, size = _resolve_entry(match, toc_cache)
    with archive_path.open("rb") as stream:
        stream.seek(offset)
        payload = stream.read(size)
    if len(payload) != size:
        raise ValueError(f"short exact read for {archive_path} :: {match.get('virtual_path')}")
    return payload


def safe_material_target(value: str) -> str:
    if not value or "\0" in value or not SAFE_STEM.fullmatch(value):
        raise ValueError(f"unsafe material filename token: {value!r}")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"non-ASCII material token is not verified: {value!r}") from exc
    target = (PREFIX + value).encode("ascii")
    if len(target) > 0xffff:
        raise ValueError(f"renamed MDR string exceeds u16 length: {value!r}")
    return (PREFIX + value + ".bmp")


def rewrite_material_strings(payload: bytes, source_filename: str, sample_entry: Dict[str, Any],
                             profile: str = CMBS_PROFILE, *,
                             report: Dict[str, Any] | None = None,
                             preserved: List[Dict[str, Any]] | None = None,
                             material_texture_sources: Mapping[str, str] | None = None
                             ) -> Tuple[bytes, List[Dict[str, Any]], Dict[str, Any]]:
    """Rename the verified ``rigid.string_1`` material tokens in one MDR.

    ``report`` reuses an existing structural parse of the same payload instead
    of parsing it again. When ``preserved`` is supplied, a token whose source
    value cannot become a safe target name is left byte-identical in the output
    and recorded in that list instead of refusing the whole model; the caller
    owns the decision and the explicit gap report.

    ``material_texture_sources`` is the caller's explicit, evidence-backed
    source-material-to-source-texture compatibility map. Its value is the real
    source bitmap stem to select, so the target MDR token and the collected
    texture keep the same ``PREFIX + source_texture`` spelling. A material with
    no entry keeps the old direct ``PREFIX + source_value`` rule.
    """
    if report is None:
        report = parse_mdr(payload, "CMBS", profile, sample_entry)
    fields = []
    for item in report["native_string_fields"]:
        match = STRING_FIELD.fullmatch(str(item.get("field_path", "")))
        if not match:
            continue
        old_value = str(item.get("native_value_display", ""))
        if not old_value:
            continue
        if item.get("native_truncated_by_embedded_nul"):
            raise ValueError(f"embedded NUL in material string {source_filename}:{item['field_path']}")
        target_material = (material_texture_sources.get(old_value, old_value)
                           if material_texture_sources else old_value)
        try:
            safe_material_target(target_material)
        except ValueError as exc:
            if preserved is None:
                raise
            preserved.append({
                "field_path": item["field_path"],
                "source_value": old_value,
                "reason": str(exc),
                "source_length_prefix_offset": int(item["length_prefix_offset"]),
                "source_bytes_offset": int(item["stream_bytes_offset"]),
                "source_byte_length": int(item["declared_byte_length"]),
                "target_status": "SOURCE_TOKEN_PRESERVED_UNRESOLVED",
            })
            continue
        length_offset = int(item["length_prefix_offset"])
        bytes_offset = int(item["stream_bytes_offset"])
        old_length = int(item["declared_byte_length"])
        if bytes_offset != length_offset + 2 or length_offset < 0 or bytes_offset + old_length > len(payload):
            raise ValueError(f"invalid parser offsets for {source_filename}:{item['field_path']}")
        stored_length = struct.unpack_from("<H", payload, length_offset)[0]
        if stored_length != old_length:
            raise ValueError(f"length prefix disagrees with parser trace at {source_filename}:{item['field_path']}")
        old_bytes = payload[bytes_offset:bytes_offset + old_length]
        if b"\0" in old_bytes:
            raise ValueError(f"embedded NUL in material bytes {source_filename}:{item['field_path']}")
        try:
            if old_bytes.decode("ascii") != old_value:
                raise ValueError(f"display value differs from raw bytes at {source_filename}:{item['field_path']}")
        except UnicodeDecodeError as exc:
            raise ValueError(f"non-ASCII material bytes are not verified at {source_filename}:{item['field_path']}") from exc
        new_value = PREFIX + target_material
        new_bytes = new_value.encode("ascii")
        if len(new_bytes) > 0xffff:
            raise ValueError(f"renamed MDR string exceeds u16 length at {source_filename}:{item['field_path']}")
        fields.append({
            "field_path": item["field_path"],
            "source_value": old_value,
            "target_value": new_value,
            "source_length_prefix_offset": length_offset,
            "source_bytes_offset": bytes_offset,
            "source_byte_length": old_length,
            "target_byte_length": len(new_bytes),
            "record_index": int(match.group(1)),
            "_new_bytes": new_bytes,
        })
    if not fields:
        if preserved:
            reparsed_payload = parse_mdr(payload, "CMBS", profile, sample_entry)
            if int(reparsed_payload["read_trace"][-1]["end_offset"]) != len(payload):
                raise ValueError(f"rewritten MDR did not parse to EOF: {source_filename}")
            return bytes(payload), [], {
                "profile": reparsed_payload["format_profile"],
                "compatibility_status": reparsed_payload["compatibility_status"],
                "source_size": len(payload),
                "target_size": len(payload),
                "record_count": reparsed_payload["outer_record_count"],
                "rigid_string_1_fields_rewritten": 0,
                "rigid_string_1_fields_preserved": len(preserved),
                "consumed_through_offset": reparsed_payload["read_trace"][-1]["end_offset"],
            }
        raise ValueError(f"no nonempty rigid.string_1 material fields in {source_filename}")

    fields.sort(key=lambda item: (item["source_length_prefix_offset"], item["source_bytes_offset"]))
    pieces: List[bytes] = []
    cursor = 0
    output_offset = 0
    mappings = []
    for item in fields:
        length_offset = item["source_length_prefix_offset"]
        bytes_offset = item["source_bytes_offset"]
        old_end = bytes_offset + item["source_byte_length"]
        if length_offset < cursor or bytes_offset < length_offset or old_end > len(payload):
            raise ValueError(f"overlapping or invalid string spans in {source_filename}")
        unchanged = payload[cursor:length_offset]
        pieces.append(unchanged)
        output_offset += len(unchanged)
        output_length_offset = output_offset
        pieces.append(struct.pack("<H", item["target_byte_length"]))
        output_offset += 2
        output_bytes_offset = output_offset
        pieces.append(item.pop("_new_bytes"))
        output_offset += item["target_byte_length"]
        mappings.append({
            **item,
            "target_length_prefix_offset": output_length_offset,
            "target_bytes_offset": output_bytes_offset,
        })
        cursor = old_end
    pieces.append(payload[cursor:])
    output = b"".join(pieces)

    preserved_rows = preserved or []
    reparsed = parse_mdr(output, "CMBS", profile, sample_entry)
    reparsed_fields = [item for item in reparsed["native_string_fields"] if STRING_FIELD.fullmatch(str(item.get("field_path", ""))) and item.get("native_value_display")]
    if len(reparsed_fields) != len(fields) + len(preserved_rows):
        raise ValueError(f"rewritten field count changed for {source_filename}")
    actual = {item["field_path"]: item["native_value_display"] for item in reparsed_fields}
    for item in mappings:
        if actual.get(item["field_path"]) != item["target_value"]:
            raise ValueError(f"rewritten material mapping did not round-trip for {source_filename}")
    for row in preserved_rows:
        if actual.get(row["field_path"]) != row["source_value"]:
            raise ValueError(f"preserved material token changed for {source_filename}:{row['field_path']}")
    if int(reparsed["read_trace"][-1]["end_offset"]) != len(output):
        raise ValueError(f"rewritten MDR did not parse to EOF: {source_filename}")
    return output, mappings, {
        "profile": reparsed["format_profile"],
        "compatibility_status": reparsed["compatibility_status"],
        "source_size": len(payload),
        "target_size": len(output),
        "record_count": reparsed["outer_record_count"],
        "rigid_string_1_fields_rewritten": len(mappings),
        "rigid_string_1_fields_preserved": len(preserved_rows),
        "consumed_through_offset": reparsed["read_trace"][-1]["end_offset"],
    }


def materialize(manifest_path: Path, output_dir: Path) -> Dict[str, Any]:
    manifest = read_json(manifest_path)
    if manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or manifest.get("source_title") != "CMBS":
        raise ValueError("expected a CMBS AIO resource manifest")
    if output_dir.exists():
        raise ValueError(f"output directory already exists; choose a new directory: {output_dir}")

    dependencies = [item for item in manifest.get("asset_dependencies", []) if item.get("owner") == OWNER]
    base_model = next((item for item in dependencies if item.get("kind") == "model" and item.get("source_filename") == "bmp-2m.mdr"), None)
    if not base_model or base_model.get("status") != "SOURCE_ARCHIVE_ENTRY":
        raise ValueError("manifest has no selected exact BMP-2M base MDR")
    lod_models = sorted((item for item in dependencies if item.get("kind") == "model_lod" and re.fullmatch(r"bmp-2m-lod-[1-5]\.mdr", str(item.get("source_filename", ""))) and item.get("status") == "SOURCE_ARCHIVE_ENTRY"), key=lambda item: int(item["runtime_lod_index"]))
    models = [base_model, *lod_models]
    if not lod_models:
        raise ValueError("manifest has no exact BMP-2M LOD MDR entries")

    texture_dependencies = {}
    for item in dependencies:
        if item.get("relation") != MATERIAL_RELATION or item.get("status") != "SOURCE_ARCHIVE_ENTRY" or not item.get("selected_source_match"):
            continue
        logical = str(item.get("logical_token", ""))
        target = safe_material_target(logical)
        if item.get("source_filename") != logical + ".bmp" or item.get("target_filename") != f"aio_cmbs_{logical}.bmp":
            raise ValueError(f"manifest material mapping is inconsistent for {logical!r}")
        texture_dependencies[logical] = item
    if not texture_dependencies:
        raise ValueError("manifest has no exact BMP-2M material bitmap dependencies")

    toc_cache: Dict[str, List[Dict[str, Any]]] = {}
    outputs: Dict[str, bytes] = {}
    model_entries = []
    all_materials = set()
    mapping_models = []
    for dependency in models:
        selected = dependency.get("selected_source_match")
        if not selected:
            raise ValueError(f"model entry lacks selected exact archive match: {dependency.get('source_filename')}")
        source_name = str(dependency["source_filename"])
        source_payload = exact_entry_bytes(selected, toc_cache)
        rewritten, string_mappings, summary = rewrite_material_strings(source_payload, source_name, selected)
        target_name = "aio_cmbs_bmp-2m.mdr" if source_name == "bmp-2m.mdr" else "aio_cmbs_" + source_name
        for item in string_mappings:
            all_materials.add(item["source_value"])
        outputs[f"models/{target_name}"] = rewritten
        model_entries.append({
            "source_filename": source_name,
            "source_archive_path": selected["archive_path"],
            "source_virtual_path": selected["virtual_path"],
            "source_offset": selected["offset"],
            "source_size": selected["size"],
            "target_filename": target_name,
            "target_path": f"models/{target_name}",
            "parse_and_rewrite": summary,
        })
        mapping_models.append({"source_filename": source_name, "target_filename": target_name, "string_mappings": string_mappings})

    missing_materials = sorted(all_materials - set(texture_dependencies), key=str.casefold)
    if missing_materials:
        raise ValueError("exact manifest bitmap dependencies are missing for parsed MDR material names: " + ", ".join(missing_materials))

    texture_entries = []
    for material in sorted(all_materials, key=str.casefold):
        dependency = texture_dependencies[material]
        selected = dependency["selected_source_match"]
        payload = exact_entry_bytes(selected, toc_cache)
        target_name = f"aio_cmbs_{material}.bmp"
        target_path = f"textures/{target_name}"
        if target_path in outputs:
            raise ValueError(f"duplicate output target: {target_path}")
        outputs[target_path] = payload
        texture_entries.append({
            "source_filename": dependency["source_filename"],
            "source_archive_path": selected["archive_path"],
            "source_virtual_path": selected["virtual_path"],
            "source_offset": selected["offset"],
            "source_size": selected["size"],
            "target_filename": target_name,
            "target_path": f"textures/{target_name}",
            "source_models": dependency.get("source_model_filenames", []),
        })

    result = {
        "schema": "cmx2-aio-bmp2m-materialized-slice/v1",
        "source_title": "CMBS",
        "target_host": "CMSF2",
        "source_vehicle_token": "bmp-2m",
        "target_vehicle_token": "aio_cmbs_bmp-2m",
        "runtime_compatibility": "UNKNOWN_NOT_TESTED",
        "serialization_note": "Only nonempty rigid.string_1 u16-length-prefixed byte strings were renamed. Other MDR byte spans are copied unchanged. Native reader path uses sequential stream reads; no file-position seek/reference was observed in the analyzed record reader. Structural round-trip parse to EOF succeeded for every emitted model.",
        "models": model_entries,
        "textures": texture_entries,
        "source_to_target_strings": mapping_models,
    }

    output_dir.mkdir(parents=True, exist_ok=False)
    for relative_path, payload in outputs.items():
        target = output_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    mapping_file = output_dir / "source_target_mapping.json"
    mapping_file.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {
        "output_dir": str(output_dir.resolve()),
        "mapping_file": str(mapping_file.resolve()),
        "models": len(model_entries),
        "textures": len(texture_entries),
        "rewritten_fields": sum(x["parse_and_rewrite"]["rigid_string_1_fields_rewritten"] for x in model_entries),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=TOOLS_DIR.parent / "db" / "derived" / "resource_manifests" / "cmbs_to_cmsf2.json")
    parser.add_argument("--output-dir", type=Path, required=True, help="new output directory; existing directories are refused")
    args = parser.parse_args()
    try:
        print(json.dumps(materialize(args.manifest, args.output_dir), ensure_ascii=False))
    except (OSError, ValueError, KeyError, NativeReadError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
