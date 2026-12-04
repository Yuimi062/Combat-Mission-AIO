#!/usr/bin/env python3
"""Append exact CMBS Name blocks to the intact host strings resource offline.

Original host ordinals and every original byte remain intact. Each nonzero
source Name gets a separate appended ordinal, preserving all language tags
and raw bytes. This prepares a resource; it does not load or deploy it.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

from brz_tool import create_brz

AIO_ROOT = Path(__file__).resolve().parents[1]


def _name_blocks(raw: bytes) -> tuple[list[dict[str, Any]], int]:
    lines = raw.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.strip() == b"Name"]
    if len(starts) != 1:
        raise ValueError("expected exactly one literal Name section")
    start = starts[0]
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].strip() and not lines[i].strip().startswith((b"<", b"/"))), len(lines))
    primary = [i for i in range(start + 1, end) if lines[i].strip().startswith(b"<E>")]
    if not primary:
        raise ValueError("Name section has no primary-language entries")
    offsets, cursor = [], 0
    for line in lines:
        offsets.append(cursor)
        cursor += len(line)
    offsets.append(cursor)
    blocks = []
    tags = {b"<G>": "de", b"<F>": "fr", b"<S>": "es", b"<I>": "it", b"<P>": "pl"}
    for index, first in enumerate(primary):
        last = primary[index + 1] if index + 1 < len(primary) else end
        translations = {}
        for line in lines[first + 1:last]:
            value = line.strip()
            if value[:3] in tags:
                translations[tags[value[:3]]] = value[3:].strip().decode("latin1")
        blocks.append({"text": lines[first].strip()[3:].strip().decode("latin1"),
                       "translations": translations, "line": first + 1,
                       "raw": raw[offsets[first]:offsets[last]]})
    return blocks, offsets[end]


def build_name_namespace(aio_root: Path = AIO_ROOT) -> tuple[dict[str, Any], bytes]:
    strings_dir = aio_root.parent / "analysis/extracted_strings"
    host_path, source_path = strings_dir / "CMSF2_strings.txt", strings_dir / "CMBS_strings.txt"
    host_raw, source_raw = host_path.read_bytes(), source_path.read_bytes()
    host, host_end = _name_blocks(host_raw)
    source, _ = _name_blocks(source_raw)
    for title, blocks in (("cmsf2", host), ("cmbs", source)):
        dictionary = json.loads((aio_root / f"db/dictionaries/{title}_names.json").read_text(encoding="utf-8-sig"))
        if len(dictionary) != len(blocks):
            raise ValueError(f"{title}: raw Name count differs from source dictionary")
        for index, (entry, block) in enumerate(zip(dictionary, blocks)):
            if (entry["source_index"] != index or entry["text"] != block["text"]
                    or entry.get("translations", {}) != block["translations"]):
                raise ValueError(f"{title}: raw Name {index} differs from dictionary")
    if source[0]["text"] or source[0]["translations"] or host[0]["text"]:
        raise ValueError("expected an empty source/host Name zero sentinel")
    # Insert at the exact Name-section end, retaining any following section.
    before, after = host_raw[:host_end], host_raw[host_end:]
    separator = b"" if before.endswith((b"\n", b"\r")) else b"\r\n"
    appended = b"".join(block["raw"] for block in source[1:])
    if after and not appended.endswith((b"\n", b"\r")):
        appended += b"\r\n"
    merged = before + separator + appended + after
    merged_blocks, _ = _name_blocks(merged)
    if len(merged_blocks) != len(host) + len(source) - 1:
        raise ValueError("prepared Name resource does not preserve ordinal boundaries")
    normalized_host_blocks: dict[bytes, list[int]] = {}
    for host_index, block in enumerate(host):
        key = block["raw"].replace(b"\r\n", b"\n")
        normalized_host_blocks.setdefault(key, []).append(host_index)
    entries = []
    for index, block in enumerate(source):
        normalized_raw = block["raw"].replace(b"\r\n", b"\n")
        candidates = normalized_host_blocks.get(normalized_raw, [])
        entries.append({
            "source_index": index,
            "prepared_host_index": 0 if index == 0 else len(host) + index - 1,
            "source_text": block["text"],
            "source_ref": f"{source_path}:Line {block['line']}",
            "source_block_bytes": len(block["raw"]),
            "existing_host_name_candidates": candidates,
            "existing_host_name_index": candidates[0] if len(candidates) == 1 else None,
            "existing_host_name_match_basis": "COMPLETE_RAW_NAME_BLOCK_CRLF_NORMALIZED",
            "existing_host_name_scope": "evidenced Name string getter path only; not a global Name identity mapping",
            "status": "ZERO_SENTINEL_PRESERVED" if index == 0 else "SOURCE_NAME_BLOCK_APPENDED",
        })
    return {
        "schema": "aio.cmbs.name-namespace.v1", "source_title": "CMBS", "target_title": "CMSF2",
        "entries": entries,
        "summary": {"original_host_entries": len(host), "source_entries": len(source),
                    "appended_source_entries": len(source) - 1, "prepared_total_entries": len(merged_blocks),
                    "max_prepared_host_index": len(merged_blocks) - 1,
                    "source_bytes": len(source_raw), "original_host_bytes": len(host_raw),
                    "prepared_resource_bytes": len(merged)},
        "source_strings": str(source_path), "host_strings": str(host_path),
        "original_host_prefix_bytes_preserved": host_end,
        "source_languages": "all raw source tags and bytes preserved, including tags not represented in the JSON dictionary",
        "runtime_dictionary_binding": "PREPARED_RESOURCE_NOT_LOADED", "runtime_ready": False,
        "native_evidence": "analysis/porting_wave32_name_native.json",
        "native_lookup_layout": {
            "source_getter": {"program": "/cmbs_unpacked.exe", "entry_va": "0x006E6B30"},
            "host_getter": {"program": "/CM Shock Force 2.exe", "entry_va": "0x006DE630"},
            "capture_ref": ".tmp/toolchain-batch12-name-loader-callees/results",
            "database_map_head_offset": 0x38,
            "default_entry_offset_in_map_node": 0x28,
            "vector_begin_offset_in_map_node": 0x5C,
            "vector_end_offset_in_map_node": 0x60,
            "entry_stride_bytes": 0x34,
            "entry_alternate_flag_offset": 0x18,
            "entry_alternate_string_offset": 0x1C,
            "index_zero": "inline default entry; not vector[-1]",
            "positive_index": "vector[index - 1], bounded by native vector length",
            "negative_or_out_of_range": "database fallback string at +0x20",
            "scope": "captured native lookup layout; not evidence that this prepared resource has been loaded",
        },
        "scope": "Name ordinal namespace only; source fields must separately be proved to reference Name before rewriting them",
    }, merged


def materialize_name_namespace(output_dir: Path, aio_root: Path = AIO_ROOT) -> dict[str, Any]:
    catalog, merged = build_name_namespace(aio_root)
    resource = output_dir / "text/strings.txt"
    resource.parent.mkdir(parents=True, exist_ok=True)
    resource.write_bytes(merged)
    catalog["resource_path"] = "text/strings.txt"
    (output_dir / "name_namespace.json").write_text(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return catalog


def build_descriptor_name_projection(capture: dict[str, Any], namespace: dict[str, Any]) -> dict[str, Any]:
    """Prepare descriptor+0x40 Name values without binding descriptor identities.

    The paired display consumers call the section ``name`` ordinal getter.
    This is deliberately separate from descriptor consumer-view candidates.
    """
    if (capture.get("schema") != "aio.ammo.descriptor-consumer-capture.wave32.v1"
            or capture.get("program") != "/cmbs_unpacked.exe"
            or int(capture.get("descriptor_base", "0"), 16) != 0xAF1894
            or capture.get("descriptor_stride") != 0x4C):
        raise ValueError("expected exact source Ammo descriptor view capture")
    if namespace.get("schema") != "aio.cmbs.name-namespace.v1":
        raise ValueError("expected prepared CMBS Name namespace")
    entries_by_source_index = {item["source_index"]: item for item in namespace["entries"]}
    rows, seen = [], set()
    for entry in capture["rows"]:
        source_id = entry["id"]
        raw = bytes.fromhex(entry["raw_hex"])
        if (type(source_id) is not int or source_id < 0 or source_id in seen or len(raw) != 0x4C
                or int(entry["address"], 16) != 0xAF1894 + source_id * 0x4C):
            raise ValueError("invalid source descriptor geometry")
        seen.add(source_id)
        name_id = struct.unpack_from("<I", raw, 0x40)[0]
        if name_id not in entries_by_source_index:
            raise ValueError(f"descriptor {source_id}: Name {name_id} is not captured")
        namespace_entry = entries_by_source_index[name_id]
        existing_index = namespace_entry["existing_host_name_index"]
        uses_existing = existing_index is not None
        prepared = existing_index if uses_existing else namespace_entry["prepared_host_index"]
        rows.append({"source_descriptor_id": source_id, "source_name_index": name_id,
                     "prepared_host_name_index": prepared,
                     "name_binding_mode": "EXISTING_HOST_NAME" if uses_existing else "PREPARED_APPEND_NAME",
                     "requires_name_resource_extension": not uses_existing,
                     "source_relative_offset": "0x40", "target_relative_offset": "0x40",
                     "prepared_raw_hex": struct.pack("<I", prepared).hex(),
                     "name_namespace_ref": f"mappings/name_namespace.json#/entries/{name_id}",
                     "host_descriptor_id": None, "runtime_ready": False})
    return {"schema": "aio.cmbs.descriptor-name-projection.v1", "rows": rows,
            "summary": {"source_referenced_descriptors": len(rows),
                        "nonzero_name_indices_prepared": sum(row["source_name_index"] != 0 for row in rows),
                        "zero_name_indices_preserved": sum(row["source_name_index"] == 0 for row in rows),
                        "existing_host_name_rows": sum(row["name_binding_mode"] == "EXISTING_HOST_NAME" for row in rows),
                        "prepared_append_name_rows": sum(row["name_binding_mode"] == "PREPARED_APPEND_NAME" for row in rows)},
            "native_evidence": "analysis/porting_wave32_root_descriptor_review.json",
            "scope": "descriptor+0x40 display Name only; descriptor identity, all other fields and runtime binding remain unresolved",
            "runtime_ready": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    catalog = materialize_name_namespace(args.output_dir)
    # Package the text resource only; the JSON catalog is not a native asset.
    archive = args.output_dir / "z_aio_cmbs_names.brz"
    count, _, _ = create_brz(str(args.output_dir / "text"), str(archive), root="text")
    print(json.dumps({"output": str(args.output_dir), "archive_entries": count, **catalog["summary"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
