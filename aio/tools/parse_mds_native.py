#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Structurally read the captured CMBS MasterModelSkinned .mds stream.

This parser implements only fields whose serialized reads are present in the
saved CMBS Ghidra Listing. It reuses the proven string/shape/base primitives
from ``parse_mdr_native_strings.Reader``; it does not use the rigid-model
reader. The channel selector table is intentionally limited to the exact
16-DWORD capture supplied with this repository and rejects other indices.
Parsed field values are structural evidence, not a CMSF2 conversion.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any

from parse_mdr_native_strings import MAX_ITEMS, NativeReadError, Reader


PROFILE = "cmbs-v104-mastermodelskinned-captured-readers"
DEFAULT_CAPTURE = Path(__file__).resolve().parents[1] / "analysis" / "porting_wave55_native_cmbs.json"


class MdsReader(Reader):
    def __init__(self, data: bytes, channel_counts: dict[int, int]):
        super().__init__(data, "CMBS")
        self.channel_counts = channel_counts

    def read_count(self, field: str, minimum_item_bytes: int = 1) -> int:
        return self.count(field, minimum_item_bytes)

    def fixed_bytes(self, field: str, size: int, detail: str) -> dict[str, Any]:
        start = self.pos
        raw = self.take(size, field)
        self.mark(field, start, detail)
        return {"start_offset": start, "end_offset": self.pos, "raw_hex": raw.hex()}

    def bone_record(self, index: int) -> dict[str, Any]:
        start = self.pos
        for key_index in range(2):
            field = f"skinned.bones[{index}].resolver_key_{key_index}"
            self.string(field)
            # The serialized MDS stores names here. Each title's reader resolves
            # them through its own runtime name registry; the resulting numeric
            # IDs are title-local and are not written into this string field.
            self.strings[-1]["cross_title_handling"] = "KEEP_NAME_HOST_REINTERNS"
        floats = []
        for j in range(3):
            offset = self.pos
            raw = self.take(4, f"skinned.bones[{index}].scalar_f32[{j}]")
            bits = struct.unpack("<I", raw)[0]
            floats.append({"offset": offset, "raw_hex": raw.hex(), "value_f32": struct.unpack("<f", raw)[0]})
            self.mark(f"skinned.bones[{index}].scalar_f32[{j}]", offset, f"FUN_00528F60: Read(4), bits=0x{bits:08x}")
        transform = self.fixed_bytes(
            f"skinned.bones[{index}].raw_0x30",
            0x30,
            "FUN_00528F60: stream Read(0x30) to object+0x1c",
        )
        named_count = self.read_count(f"skinned.bones[{index}].named_records.count", 0x32)
        named = []
        for j in range(named_count):
            row_start = self.pos
            self.string(f"skinned.bones[{index}].named_records[{j}].name")
            raw = self.take(0x30, f"skinned.bones[{index}].named_records[{j}].raw_0x30")
            named.append({"start_offset": row_start, "end_offset": self.pos, "raw_0x30_hex": raw.hex()})
            self.mark(
                f"skinned.bones[{index}].named_records[{j}]",
                row_start,
                "FUN_00643BF0: string helper then Read(0x30); in-memory stride 0x48, remaining fields are not serialized here",
            )
        self.shape(f"skinned.bones[{index}].shape")
        self.mark(f"skinned.bones[{index}]", start, "FUN_00528F60 / FUN_00528D80 / FUN_00643BF0 / FUN_00630F20")
        return {
            "index": index,
            "start_offset": start,
            "end_offset": self.pos,
            "named_record_count": named_count,
            "scalar_f32": floats,
            "raw_0x30": transform,
            "named_records": named,
        }

    def three_dword_vector(self, field: str) -> dict[str, Any]:
        start = self.pos
        count = self.read_count(field + ".count", 12)
        values = []
        for i in range(count):
            item_start = self.pos
            raw = self.take(12, f"{field}[{i}]")
            values.append({"offset": item_start, "raw_hex": raw.hex(), "dwords": list(struct.unpack("<III", raw))})
            self.mark(f"{field}[{i}]", item_start, "FUN_0061E9E0: 3 sequential Read(4) operations; in-memory stride 0x10")
        self.mark(field, start, "FUN_0061E9E0")
        return {"count": count, "start_offset": start, "end_offset": self.pos, "items": values}

    def channel_records(self, count: int) -> list[dict[str, Any]]:
        records = []
        for i in range(count):
            start = self.pos
            selector_at = self.pos
            selector = self.unpack("<b", f"skinned.channel_records[{i}].selector_i8")
            self.mark(f"skinned.channel_records[{i}].selector_i8", selector_at, f"FUN_0061E250: MOVSX signed byte; selector={selector}")
            if selector not in self.channel_counts:
                raise NativeReadError(
                    f"channel selector {selector} at 0x{selector_at:x} is outside the exact captured table window; "
                    "refusing to infer a channel length"
                )
            length = self.channel_counts[selector]
            if length > MAX_ITEMS or length > len(self.data) - self.pos:
                raise NativeReadError(f"channel selector {selector} gives invalid byte length {length} at 0x{selector_at:x}")
            blob = self.take(length, f"skinned.channel_records[{i}].byte_payload")
            self.mark(f"skinned.channel_records[{i}].byte_payload", self.pos - length, f"Read({length}) from DAT_00B5E380[{selector}]")
            word_bytes = length * 4
            if word_bytes > len(self.data) - self.pos:
                raise NativeReadError(f"channel selector {selector} gives invalid DWORD payload length {word_bytes} at 0x{self.pos:x}")
            words = self.take(word_bytes, f"skinned.channel_records[{i}].dword_payload")
            self.mark(f"skinned.channel_records[{i}].dword_payload", self.pos - word_bytes, f"Read({length}*4) from DAT_00B5E380[{selector}]")
            self.mark(f"skinned.channel_records[{i}]", start, "FUN_0061E250; native selector-indexed byte and DWORD payload")
            records.append({
                "index": i,
                "start_offset": start,
                "end_offset": self.pos,
                "selector_i8": selector,
                "captured_table_length": length,
                "byte_payload_hex": blob.hex(),
                "dword_payload_hex": words.hex(),
                "table_semantics": "UNKNOWN; exact value used only as the two native read lengths",
            })
        return records

    def geometry_record(self, index: int) -> dict[str, Any]:
        start = self.pos
        dwords = []
        for j in range(3):
            at = self.pos
            value = self.unpack("<I", f"skinned.geometry[{index}].dword[{j}]")
            dwords.append({"offset": at, "value_u32": value})
            self.mark(f"skinned.geometry[{index}].dword[{j}]", at, "FUN_0061E250: Read(4)")
        clamp_values = []
        for j in range(12):
            at = self.pos
            raw = self.take(4, f"skinned.geometry[{index}].vector_f32[{j}]")
            clamp_values.append({"offset": at, "raw_hex": raw.hex(), "value_f32": struct.unpack("<f", raw)[0]})
            self.mark(f"skinned.geometry[{index}].vector_f32[{j}]", at, "FUN_00610C60: Read(4); value is normalized/clamped after read")
        self.string(f"skinned.geometry[{index}].string")
        self.mark(f"skinned.geometry[{index}]", start, "FUN_0061E250 / FUN_00610C60 / FUN_006E3D70; 0x54 in-memory stride")
        return {"index": index, "start_offset": start, "end_offset": self.pos, "dwords": dwords, "serialized_f32_before_native_clamp": clamp_values}

    def skinned_record(self, index: int) -> dict[str, Any]:
        start = self.pos
        base_start = self.pos
        self.base(index)
        # Reader.base is reused from the existing structural reader. Add a
        # source-specific aggregate event without relabeling the last child.
        self.mark(f"record[{index}].base.source_entry", base_start, "FUN_0061A670; field order independently matched to the common Reader primitive")

        bone_count = self.read_count(f"record[{index}].skinned.bones.count", 0xF5)
        bones = [self.bone_record(i) for i in range(bone_count)]

        vector = self.three_dword_vector(f"record[{index}].skinned.vector_0")

        channel_count = self.read_count(f"record[{index}].skinned.channel_records.count", 1)
        channels = self.channel_records(channel_count)

        vector_u32_counts = []
        for name in ("vector_1", "vector_2"):
            count = self.read_count(f"record[{index}].skinned.{name}.count", 4)
            start_vec = self.pos
            raw = self.take(count * 4, f"record[{index}].skinned.{name}.data")
            self.mark(f"record[{index}].skinned.{name}.data", start_vec, f"Read({count}*4)")
            self.mark(f"record[{index}].skinned.{name}", start_vec - 4, "FUN_0061E250: count followed by count DWORDs")
            vector_u32_counts.append({"name": name, "count": count, "start_offset": start_vec - 4, "end_offset": self.pos, "raw_hex": raw.hex()})

        geometry_count = self.read_count(f"record[{index}].skinned.geometry.count", 0x3E)
        geometry = [self.geometry_record(i) for i in range(geometry_count)]
        self.mark(f"record[{index}].skinned", start, "FUN_0061E250; MasterModelSkinned, not MasterModelRigid")
        return {
            "index": index,
            "start_offset": start,
            "end_offset": self.pos,
            "bone_count": bone_count,
            "bones": bones,
            "three_dword_vector": vector,
            "channel_record_count": channel_count,
            "channel_records": channels,
            "u32_vectors": vector_u32_counts,
            "geometry_count": geometry_count,
            "geometry": geometry,
        }


def load_channel_counts(path: Path) -> tuple[dict[int, int], dict[str, Any]]:
    capture = json.loads(path.read_text(encoding="utf-8"))
    if capture.get("program") != "cmbs_unpacked.exe":
        raise NativeReadError(f"channel table evidence must be for cmbs_unpacked.exe, got {capture.get('program')!r}")
    table = capture.get("channel_table_consumer_window_16_dwords")
    if not isinstance(table, dict) or table.get("base") != "00b5e380" or table.get("stride_bytes") != 4:
        raise NativeReadError("capture does not contain the exact CMBS DAT_00B5E380 consumer window")
    entries = table.get("entries")
    if not isinstance(entries, list) or len(entries) != 16:
        raise NativeReadError("expected exact 16-DWORD consumer-window evidence")
    values: dict[int, int] = {}
    for expected_index, entry in enumerate(entries):
        if entry.get("index") != expected_index or entry.get("address", "").lower() != f"{0x00B5E380 + 4 * expected_index:08x}":
            raise NativeReadError("channel table entries do not match base/stride/index evidence")
        raw = bytes.fromhex(entry.get("raw_hex", ""))
        if len(raw) != 4:
            raise NativeReadError(f"channel table entry {expected_index} is not exactly 4 bytes")
        values[expected_index] = struct.unpack("<I", raw)[0]
    return values, {"capture_path": str(path), "program": capture["program"], "base_va": "00b5e380", "captured_indices": [0, 15], "capacity": "UNKNOWN; 16 DWORD consumer window only"}


def parse_mds(data: bytes, channel_counts: dict[int, int], entry_name: str = "") -> dict[str, Any]:
    reader = MdsReader(data, channel_counts)
    outer_at = reader.pos
    outer_count = reader.read_count("outer.skinned_record_count", 1)
    reader.trace[-1]["detail"] = "FUN_00694030 reads a u32 count before dispatching virtual +0x54 to FUN_0061E250"
    records = [reader.skinned_record(i) for i in range(outer_count)]
    trailing = len(data) - reader.pos
    if trailing != 0:
        raise NativeReadError(f"known reader sequence ended at 0x{reader.pos:x}; {trailing} unconsumed bytes remain (no unknown tail is skipped)")
    return {
        "schema": "cmx2-cmbs-mds-native-structural/v1",
        "source_title": "CMBS",
        "format_profile": PROFILE,
        "runtime_ready": False,
        "entry_name": entry_name,
        "payload_size": len(data),
        "outer_record_count": outer_count,
        "records": records,
        "read_trace": reader.trace,
        "native_string_fields": reader.strings,
        "end_offset": reader.pos,
        "trailing_bytes": trailing,
        "compatibility_status": "CMBS_MASTERMODELSKINNED_STRUCTURAL_ONLY",
        "unknown_semantics": [
            "For skinned.bones[*].resolver_key_0/1, preserve the serialized name and let the CMSF2 reader resolve it into its own title-local ID; no fixed numeric cross-title mapping is needed for these two fields. This does not establish other MDS fields or render compatibility.",
            "DAT_00B5E380 table semantics and full native extent remain UNKNOWN; only indices 0..15 are captured and accepted.",
            "Serialized field values do not establish cross-title rendering or runtime compatibility.",
        ],
        "evidence": {
            "body_reader": "FUN_0061E250",
            "outer_dispatch": "FUN_00694030",
            "base_reader": "FUN_0061A670",
            "bone_reader": "FUN_00528F60; FUN_00528D80; FUN_00643BF0; FUN_00630F20",
            "bone_name_resolver": {
                "source": "cmbs_unpacked.exe FUN_00528D80 -> FUN_006E3D70 -> FUN_006948E0(create=1), result stored at runtime object+4/+8",
                "host": "CM Shock Force 2.exe FUN_00527ED0 -> FUN_006DB870 -> FUN_0068CC70(create=1), result stored at runtime object+4/+8",
                "handling": "serialized resolver_key_0/1 names are kept; host resolves title-local IDs from the names",
                "canonicalizer_evidence": "analysis/porting_wave58_mds_name_resolver.md; both meubipede marker and bipNN-to-bip01 handling match in the reviewed resolver branches",
            },
            "channel_reader": "FUN_0061E250; source DAT_00B5E380 indexed by signed byte",
            "geometry_reader": "FUN_00610C60 + FUN_006E3D70",
            "capture": "analysis/porting_wave55_native_cmbs.json",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path, help="exactly extracted CMBS MDS entry")
    parser.add_argument("--capture", type=Path, default=DEFAULT_CAPTURE, help="saved exact CMBS channel table capture")
    parser.add_argument("--output", type=Path, help="JSON output path; stdout when omitted")
    args = parser.parse_args()
    try:
        table, table_evidence = load_channel_counts(args.capture)
        report = parse_mds(args.payload.read_bytes(), table, args.payload.name)
        report["evidence"]["channel_table"] = table_evidence
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(json.dumps({"entry_name": report["entry_name"], "compatibility_status": report["compatibility_status"], "outer_record_count": report["outer_record_count"], "payload_size": report["payload_size"], "read_events": len(report["read_trace"]), "consumed_bytes": report["end_offset"]}, ensure_ascii=False))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
