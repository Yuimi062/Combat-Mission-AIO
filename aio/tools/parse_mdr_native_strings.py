#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read analyzed CMX2 MasterModelRigid serialized fields and string offsets.

The CMSF2 v2.13 and CMBS rigid readers have matching serialized layouts. The
historical CMBS profile remains limited to five v104 BMP-2M entries. A separate
native rigid structural profile applies to exact entries selected through the
vehicle rigid loader and requires EOF alignment. It does not cover skinned
models or establish cross-title rendering. Profiles are selected explicitly.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List


CMSF2_PROFILE = "cmsf2-v2.13-mastermodelrigid"
CMBS_PROFILE = "cmbs-v104-bmp2m-observed-mastermodelrigid"
CMBS_RIGID_PROFILE = "cmbs-native-mastermodelrigid-structural"
# Compatibility alias for existing CMSF2-only callers.
PROFILE = CMSF2_PROFILE
MAX_ITEMS = 1_000_000
CMBS_OBSERVED_SAMPLES = {
    "bmp-2m.mdr": (16_555_076, 625_706),
    "bmp-2m-lod-1.mdr": (15_523_689, 469_898),
    "bmp-2m-lod-2.mdr": (15_993_587, 315_891),
    "bmp-2m-lod-3.mdr": (16_309_478, 169_882),
    "bmp-2m-lod-4.mdr": (16_479_360, 75_716),
}


def classify_string(field: str, source_title: str) -> tuple[str, str]:
    if source_title == "CMBS" and field.endswith(".rigid.string_1"):
        return (
            "CMBS_RIGID_STRING_1_NATIVE_FIELD",
            "Read at MasterModelRigid +0x2d0. CMBS FUN_00640CB0 passes this field to the bitmap candidate reader without a filename branch. Dependency extraction still requires the native rigid model path and a complete structural parse; runtime tags/caps remain unknown.",
        )
    if source_title != "CMSF2":
        return "UNKNOWN_CROSS_TITLE_STRING", "Field structure is readable under the explicit CMSF2 probe profile, but CMSF2 consumer evidence is not verified for this source title."
    if ".rigid.named_records[" in field and field.endswith("].string"):
        return "NAMED_TRANSFORM_LOOKUP_KEY", "No external asset dependency; FUN_0063A4E0 matches this key in the +0x318 vector and copies its following 0x30-byte/12-float transform."
    if field.endswith(".rigid.string_0"):
        return "COMPONENT_LABEL_ACCESSOR", "No external asset dependency established; MasterModelRigid vtable slot +0x44 targets FUN_0068A440, which copies object string +0x144 to a caller buffer."
    if field.endswith(".rigid.string_1"):
        return "OPAQUE_INTERNAL_STRING", "External dependency UNKNOWN; serialized at object +0x2d0, no file-loading consumer established."
    return "UNKNOWN_SERIALIZED_STRING", "Dependency UNKNOWN; no consumer role established."


class NativeReadError(ValueError):
    pass


class Reader:
    def __init__(self, data: bytes, source_title: str):
        self.data = data
        self.source_title = source_title
        self.pos = 0
        self.strings: List[Dict[str, Any]] = []
        self.trace: List[Dict[str, Any]] = []

    def take(self, size: int, what: str) -> bytes:
        if size < 0 or size > len(self.data) - self.pos:
            raise NativeReadError(f"truncated {what} at 0x{self.pos:x}: need {size}, have {max(0, len(self.data)-self.pos)}")
        start = self.pos
        self.pos += size
        return self.data[start:self.pos]

    def unpack(self, fmt: str, what: str) -> Any:
        return struct.unpack(fmt, self.take(struct.calcsize(fmt), what))[0]

    def mark(self, path: str, start: int, detail: str = "") -> None:
        self.trace.append({"field_path": path, "start_offset": start, "end_offset": self.pos, "bytes_read": self.pos - start, "detail": detail})

    def count(self, what: str, minimum_item_bytes: int = 1) -> int:
        at = self.pos
        count = self.unpack("<I", f"{what}.count")
        if count > MAX_ITEMS:
            raise NativeReadError(f"unreasonable {what} count {count} at 0x{at:x}")
        if minimum_item_bytes and count > (len(self.data) - self.pos) // minimum_item_bytes:
            raise NativeReadError(f"{what} count {count} exceeds remaining payload at 0x{self.pos:x}")
        self.mark(what + ".count", at, f"u32={count}")
        return count

    def string(self, field: str) -> None:
        start = self.pos
        length = self.unpack("<H", field + ".u16_length")
        bytes_start = self.pos
        remaining = length
        appended = bytearray()
        native_chunk_lengths = []
        while remaining:
            size = min(remaining, 0xff)
            chunk = self.take(size, field + ".bytes")
            visible = chunk.split(b"\0", 1)[0]
            appended.extend(visible)
            native_chunk_lengths.append(len(visible))
            remaining -= size
        try:
            value = appended.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            value = appended.decode("utf-8", errors="replace")
            encoding = "unknown-bytes; lossy UTF-8 display only"
        semantic_role, dependency_type = classify_string(field, self.source_title)
        item = {
            "field_path": field,
            "length_prefix_offset": start,
            "length_prefix_bytes": 2,
            "declared_byte_length": length,
            "stream_bytes_offset": bytes_start,
            "native_appended_chunk_lengths": native_chunk_lengths,
            "native_truncated_by_embedded_nul": any(n < min(0xff, length - i * 0xff) for i, n in enumerate(native_chunk_lengths)),
            "encoding": encoding,
            "native_value_display": value,
            "semantic_role": semantic_role,
            "dependency_type": dependency_type,
        }
        self.strings.append(item)
        self.mark(field, start, f"u16 length={length}")

    def shape(self, field: str) -> None:
        start = self.pos
        # FUN_00629B90: u8 + 11 separate f32 reads; FUN_0062A4C0: six
        # records, four f32 reads each (the in-memory stride is 0x18); then
        # fixed 0x0c and 0x18 byte reads.
        self.take(1 + 11 * 4 + 6 * 4 * 4 + 0x0c + 0x18, field)
        self.mark(field, start, "u8 + 11*f32 + 6*(4*f32) + 0x0c + 0x18")

    def base(self, record: int) -> tuple[int, int]:
        start = self.pos
        self.take(1, f"record[{record}].base.flag_u8")
        self.string(f"record[{record}].base.string_0")
        self.shape(f"record[{record}].base.shape")
        count_u16 = self.count(f"record[{record}].base.u16_vector", 2)
        self.take(count_u16 * 2, f"record[{record}].base.u16_vector.data")
        count_u32 = self.count(f"record[{record}].base.u32_vector", 4)
        self.take(count_u32 * 4, f"record[{record}].base.u32_vector.data")
        self.mark(f"record[{record}].base", start, "FUN_00613820")
        self.take(4, f"record[{record}].base.scalar_u32")
        pair_count_at = self.pos
        pair_count = self.unpack("<h", f"record[{record}].base.string_pair_count")
        self.mark(f"record[{record}].base.string_pair_count", pair_count_at, f"i16={pair_count}")
        if pair_count < 0 or pair_count > MAX_ITEMS:
            raise NativeReadError(f"invalid string-pair count {pair_count} at 0x{pair_count_at:x}")
        for i in range(pair_count):
            self.string(f"record[{record}].base.string_pairs[{i}].first")
            self.string(f"record[{record}].base.string_pairs[{i}].second")
        return count_u16, count_u32

    def named_records(self, record: int) -> int:
        field = f"record[{record}].rigid.named_records"
        count = self.count(field, 2)
        for i in range(count):
            self.string(f"{field}[{i}].string")
            self.take(0x30, f"{field}[{i}].raw_0x30")
        return count

    def fixed_three(self, field: str) -> None:
        start = self.pos
        # FUN_006177B0 iterates ECX..ECX+0x24 in 0x0c in-memory steps:
        # three elements, each serialized as 1+1+4+4 bytes.
        self.take(3 * (1 + 1 + 4 + 4), field)
        self.mark(field, start, "3 elements x (u8 + u8 + f32 + f32), in-memory stride 0x0c")

    def rigid(self, index: int) -> Dict[str, Any]:
        start = self.pos
        base_u16_count, base_u32_count = self.base(index)
        self.string(f"record[{index}].rigid.string_0")
        self.take(0x30, f"record[{index}].rigid.raw_0x30_0")
        self.take(0x30, f"record[{index}].rigid.raw_0x30_1")
        named_count = self.named_records(index)
        self.fixed_three(f"record[{index}].rigid.fixed3_0")
        self.fixed_three(f"record[{index}].rigid.fixed3_1")
        self.take(12 * 4, f"record[{index}].rigid.scalar12")
        self.string(f"record[{index}].rigid.string_1")
        self.shape(f"record[{index}].rigid.shape")
        count_u32 = self.count(f"record[{index}].rigid.u32_vector", 4)
        self.take(count_u32 * 4, f"record[{index}].rigid.u32_vector.data")
        count_u16 = self.count(f"record[{index}].rigid.u16_vector", 2)
        self.take(count_u16 * 2, f"record[{index}].rigid.u16_vector.data")
        count_records = self.count(f"record[{index}].rigid.variable_records", 16)
        word_counts = []
        for sub in range(count_records):
            self.take(12, f"record[{index}].rigid.variable_records[{sub}].float3")
            word_count = self.count(f"record[{index}].rigid.variable_records[{sub}].u32_vector", 4)
            self.take(word_count * 4, f"record[{index}].rigid.variable_records[{sub}].u32_vector.data")
            word_counts.append(word_count)
        self.mark(f"record[{index}].rigid", start, "FUN_00614B50")
        return {"index": index, "start_offset": start, "end_offset": self.pos,
                "named_record_count": named_count,
                "base_u16_vector_count": base_u16_count, "base_u32_vector_count": base_u32_count,
                "u32_vector_count": count_u32, "u16_vector_count": count_u16,
                "variable_record_count": count_records,
                "variable_record_word_counts": word_counts}


def parse(
    data: bytes,
    source_title: str = "CMSF2",
    profile: str | None = None,
    sample_entry: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    if source_title not in {"CMSF2", "CMBS", "CMBN"}:
        raise NativeReadError(f"unsupported source title {source_title!r}")
    expected_profile = CMBS_PROFILE if source_title == "CMBS" else CMSF2_PROFILE
    if source_title == "CMBS" and profile == CMBS_RIGID_PROFILE:
        expected_profile = CMBS_RIGID_PROFILE
    if source_title == "CMBS" and profile is None:
        raise NativeReadError("CMBS parsing requires explicit cmbs-v104-bmp2m-observed-mastermodelrigid profile selection")
    if profile is not None and profile != expected_profile:
        raise NativeReadError(f"source title {source_title} requires profile {expected_profile}")
    if source_title == "CMBS":
        if not isinstance(sample_entry, dict):
            raise NativeReadError("CMBS profiles require exact source-entry metadata")
        filename = str(sample_entry.get("filename", "")).casefold()
        archive_name = Path(str(sample_entry.get("archive_path", ""))).name.casefold()
        expected_location = CMBS_OBSERVED_SAMPLES.get(filename)
        try:
            location = (int(sample_entry["offset"]), int(sample_entry["size"]))
        except (KeyError, TypeError, ValueError):
            location = None
        if profile == CMBS_RIGID_PROFILE:
            if not filename.endswith(".mdr") or location is None or location[0] < 0 or location[1] <= 0:
                raise NativeReadError("native rigid profile requires an exact positive-size MDR entry")
        elif archive_name != "black sea v104.brz" or expected_location is None or location != expected_location:
            raise NativeReadError("unsupported CMBS sample for observed profile; only the five exact BMP-2M entries in black sea v104.brz are verified")
    reader = Reader(data, source_title)
    outer_start = reader.pos
    record_count = reader.unpack("<I", "outer.u32_record_count")
    reader.mark("outer.record_count", outer_start, f"u32={record_count}; FUN_0068BC40")
    if record_count > MAX_ITEMS:
        raise NativeReadError(f"unreasonable outer record count {record_count}")
    records = []
    for index in range(record_count):
        try:
            records.append(reader.rigid(index))
        except NativeReadError as exc:
            raise NativeReadError(f"record {index}: {exc}") from exc
    if reader.pos != len(data):
        raise NativeReadError(f"native reader consumed 0x{reader.pos:x} of 0x{len(data):x} bytes; trailing bytes remain")
    profile = expected_profile
    if source_title == "CMSF2":
        compatibility = "CMSF2_NATIVE_PROFILE"
        dependency_status = "CMSF2_CONSUMER_ROLES_PARTIAL"
        loader = "/CM Shock Force 2.exe FUN_0068BC40; record reader FUN_00614B50; base reader FUN_00613820; string reader FUN_006DB870."
    elif source_title == "CMBS":
        compatibility = ("CMBS_NATIVE_RIGID_STRUCTURE_ONLY" if profile == CMBS_RIGID_PROFILE else
                         "CMBS_V104_BMP2M_OBSERVED_NATIVE_PROFILE")
        dependency_status = "CMBS_NATIVE_RIGID_MATERIAL_CONSUMER_PARTIAL"
        loader = "/cmbs_unpacked.exe FUN_006938B0 allocates rigid objects and calls FUN_0061BA80 for each stream record; base FUN_0061A670; string FUN_006E3D70. New profile evidence: analysis/porting_wave28_mdr_native_source.json. Structural parsing does not prove host rendering."
    else:
        compatibility = "CROSS_TITLE_STRUCTURAL_PROBE_ONLY"
        dependency_status = "CROSS_TITLE_SEMANTICS_UNKNOWN"
        loader = "Structural probe only; CMSF2 functions are used as the reference profile, and CMBN native consumers were not verified."
    return {
        "schema": "cmsf2-mdr-native-strings/v1",
        "format_profile": profile,
        "source_title": source_title,
        "compatibility_status": compatibility,
        "version_marker": None,
        "version_note": "No version discriminator observed in FUN_0068BC40/FUN_00614B50; selection is explicit and does not establish cross-title compatibility.",
        "payload_size": len(data),
        "outer_record_count": record_count,
        "parsed_records": records,
        "native_string_fields": reader.strings,
        "read_trace": reader.trace,
        "dependency_status": dependency_status,
        "runtime_ready": False,
        "evidence": {
            "loader_and_reader": loader,
            "serialized_layout_comparison": "Native Ghidra comparison found matching field order, stream read widths, count loops, and conditional record layout for the profiled CMSF2/CMBS functions; see aio/analysis/cmbs_host_mdr_reader_comparison.md.",
            "functions_revision": (None if profile == CMBS_RIGID_PROFILE else
                                   90 if source_title == "CMSF2" else (168 if source_title == "CMBS" else None)),
            "functions_revision_note": "Historical profile capture revision, not the current Ghidra database state; native rigid expansion query revisions remain in analysis/porting_wave28_mdr_native_source.json.",
            "observed_source_entry": ({
                "archive_name": Path(str(sample_entry["archive_path"])).name,
                "filename": str(sample_entry["filename"]),
                "offset": int(sample_entry["offset"]),
                "size": int(sample_entry["size"]),
            } if source_title == "CMBS" else None),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path, help="exactly extracted MDR payload")
    parser.add_argument("--source-title", required=True, choices=("CMSF2", "CMBN", "CMBS"), help="source game; CMBN remains a CMSF2-layout structural probe")
    parser.add_argument("--profile", required=True, choices=(CMSF2_PROFILE, CMBS_PROFILE, CMBS_RIGID_PROFILE), help="explicit source reader profile; structural CMBS profile requires the native rigid load path")
    parser.add_argument("--source-archive", type=Path, help="source archive path required by the CMBS observed profile")
    parser.add_argument("--model-filename", help="exact source entry filename required by the CMBS observed profile")
    parser.add_argument("--entry-offset", type=int, help="exact source entry offset required by the CMBS observed profile")
    parser.add_argument("--entry-size", type=int, help="exact source entry size required by the CMBS observed profile")
    parser.add_argument("--output", type=Path, help="write JSON report; default stdout")
    args = parser.parse_args()
    expected_profile = CMBS_PROFILE if args.source_title == "CMBS" else CMSF2_PROFILE
    if args.source_title == "CMBS" and args.profile == CMBS_RIGID_PROFILE:
        expected_profile = CMBS_RIGID_PROFILE
    if args.profile != expected_profile:
        parser.error(f"--source-title {args.source_title} requires --profile {expected_profile}")
    sample_entry = None
    if args.source_title == "CMBS":
        if not all((args.source_archive, args.model_filename, args.entry_offset is not None, args.entry_size is not None)):
            parser.error("CMBS observed profile requires --source-archive, --model-filename, --entry-offset, and --entry-size")
        sample_entry = {
            "archive_path": str(args.source_archive),
            "filename": args.model_filename,
            "offset": args.entry_offset,
            "size": args.entry_size,
        }
    try:
        report = parse(args.payload.read_bytes(), args.source_title, args.profile, sample_entry)
    except (OSError, NativeReadError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(json.dumps({"source_title": report["source_title"], "compatibility_status": report["compatibility_status"], "outer_record_count": report["outer_record_count"], "strings": len(report["native_string_fields"]), "payload_size": report["payload_size"], "consumed_bytes": report["read_trace"][-1]["end_offset"] if report["read_trace"] else 4}, ensure_ascii=False))
    else:
        sys.stdout.write(json.dumps({"source_title": report["source_title"], "compatibility_status": report["compatibility_status"], "outer_record_count": report["outer_record_count"], "strings": len(report["native_string_fields"]), "payload_size": report["payload_size"], "consumed_bytes": report["read_trace"][-1]["end_offset"] if report["read_trace"] else 4}, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
