#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Copy the source-title soldier-name TEXT lists the host request still needs.

The host startup path ``FUN_007360f0`` walks the nation-prefix table at
``0x00B8C6D0`` (16 slots, stride 0x14; ``MOV ESI,0xb8c6d0`` @0073624c,
``ADD ESI,0x14`` @0073631a, ``CMP ESI,0xb8c810`` @0073631d) and requests the
unprefixed basename ``soldier names <nation>.txt`` for each slot.  The engine
resolver then probes that name and skips the slot when it is absent
(``FUN_0068f020`` @007362c1, ``JZ`` @007362df), so a missing list is a missing
Data member, not a failed identity.

The request set is decided by the consumer, not by the source nation table: a
slot is only probed when its nation appears in the host prefix table, so the
demand is ``source title nation table ∩ host prefix table`` (the host slots
are read from the host executable, never assumed).  Slots outside that
intersection are never requested and get no list.  Each demanded slot then
falls in exactly one of:

  * the host archive set already serves that exact basename -> left untouched
    (the host nation's own list answers the request; a copy under the same
    unprefixed name would replace it),
  * the source archive set still carries the exact basename -> copied byte for
    byte, and
  * neither side carries it -> recorded as absent, and the startup loader probes
    the name, finds no member, and skips that single slot (the native skip path),
    never blocking the slots it can serve.

The copied lists are read from the exact indexed source archive entry named by
the manifest (its own ``archives_indexed`` set, never a hardcoded offset or
drive) and packed into one BRZ whose entry names are exactly the native
basenames and whose catalog declares the standard ``Data/<archive>`` install
path.  Bytes are never re-encoded: the file is UTF-8 or latin-1 whatever the
source wrote.

No game process, no installer and no Data write happens here; the output is an
asset root a pack build stages.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
AIO_ROOT = TOOLS_DIR.parent
REPO_ROOT = AIO_ROOT.parent
sys.path.insert(0, str(TOOLS_DIR))

from brz_tool import create_brz_from_files, parse_brz_toc  # noqa: E402
from build_resource_manifest import (  # noqa: E402
    apply_cmbs_archive_selection,
    index_archive,
    resource_source,
)
from materialize_cmbs_bmp2m_slice import exact_entry_bytes, toc_entries_from_index  # noqa: E402

CATALOG_SCHEMA = "aio.cmbs.soldier-names.v1"
ARCHIVE_NAME = "z_aio_cmbs_soldier_names.brz"
NATIVE_DIRECTORY = "text"
NATIVE_PREFIX = "soldier names "
NATIVE_EXTENSION = ".txt"
NATION_TABLE_SITE = ("FUN_007360f0 0073624c MOV ESI,0xb8c6d0 / 0073631a ADD ESI,0x14 / "
                     "0073631d CMP ESI,0xb8c810")
MISSING_MEMBER_SKIP = "FUN_0068f020 @007362c1 existence test; JZ @007362df skips the slot"
# The host prefix table is read from the host executable itself: 16 inline
# nation names from 0x00B8C6D0 up to 0x00B8C810 at stride 0x14, where each
# slot is a NUL-padded name (up to 16 bytes) followed by one DWORD.
HOST_PREFIX_TABLE_VA = 0x00B8C6D0
HOST_PREFIX_TABLE_END_VA = 0x00B8C810
HOST_PREFIX_STRIDE = 0x14
HOST_PREFIX_TAIL_BYTES = 0x04
HOST_PREFIX_NAME_BYTES = HOST_PREFIX_STRIDE - HOST_PREFIX_TAIL_BYTES


class Blocked(Exception):
    def __init__(self, status: str, detail: str) -> None:
        super().__init__(f"{status}: {detail}")
        self.status = status
        self.detail = detail


def load_json(path: Path) -> Any:
    with Path(path).open("rb") as stream:
        return json.loads(stream.read().decode("utf-8-sig"))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def _archive_index(manifest: Dict[str, Any]) -> Tuple[Dict[str, List[Dict[str, Any]]],
                                                      Dict[str, List[Dict[str, Any]]],
                                                      List[Dict[str, Any]]]:
    """Index every archive the manifest lists, keyed by the casefolded basename."""
    entries: Dict[str, List[Dict[str, Any]]] = {}
    toc_cache: Dict[str, List[Dict[str, Any]]] = {}
    indexed: List[Dict[str, Any]] = []
    for archive_info in manifest.get("archives_indexed") or []:
        archive_path = Path(str(archive_info.get("archive_path", "")))
        if not archive_path.is_file():
            raise Blocked("SOURCE_ARCHIVE_UNAVAILABLE",
                          f"indexed source archive is unavailable: {archive_path}")
        archive = index_archive(archive_path)
        toc_cache[str(Path(archive["archive_path"]).resolve()).casefold()] = \
            toc_entries_from_index(archive)
        for entry in archive["entries"]:
            entries.setdefault(entry["filename"].casefold(), []).append({
                **entry,
                "archive": archive["archive"],
                "archive_path": archive["archive_path"],
                "archive_version": archive["format_version"],
            })
        indexed.append({
            "archive": archive["archive"],
            "archive_path": archive["archive_path"],
            "format_version": archive["format_version"],
            "entry_count": archive["entry_count"],
            "toc_size": archive["toc_size"],
        })
    if not indexed:
        raise Blocked("SOURCE_ARCHIVE_SET_EMPTY",
                      f"{manifest.get('source_title', 'unknown')} manifest lists no archives")
    return entries, toc_cache, indexed


def host_executable(host_manifest: Dict[str, Any]) -> Path:
    """The host executable the host manifest was captured from, by basename.

    The host manifest's own inputs point at its capture host (``CM Shock Force
    2.exe``); the repository reads the same name from the install root it runs
    in.  Only that exact basename is selected, never a directory sweep.
    """
    wanted = "CM Shock Force 2.exe".casefold()
    candidates: List[Path] = []
    for value in (host_manifest.get("inputs") or {}).values():
        if not isinstance(value, str):
            continue
        for part in value.replace("/", "\\").split("\\"):
            if part.casefold() == wanted:
                candidates.append(Path(value))
                break
    for parent in (REPO_ROOT,):
        candidates.append(parent / "CM Shock Force 2.exe")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise Blocked("HOST_EXECUTABLE_MISSING",
                  "the host prefix table cannot be read: no CM Shock Force 2.exe "
                  f"under {REPO_ROOT}")


def host_nation_prefixes(exe_path: Path) -> List[Dict[str, Any]]:
    """The host's own soldier-name request slots, read from its prefix table.

    ``FUN_007360f0`` walks ``0x00B8C6D0``..``0x00B8C810`` at stride ``0x14``
    and builds ``soldier names <slot>.txt`` from the slot's inline name, so the
    slot strings (not a source nation list) are what the consumer can request.
    """
    raw = Path(exe_path).read_bytes()
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise Blocked("HOST_EXECUTABLE_INVALID", f"{exe_path} is not an MZ image")
    pe_offset = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise Blocked("HOST_EXECUTABLE_INVALID", f"{exe_path} has no PE signature")
    section_count = struct.unpack_from("<H", raw, pe_offset + 6)[0]
    optional_size = struct.unpack_from("<H", raw, pe_offset + 20)[0]
    optional = pe_offset + 24
    if struct.unpack_from("<H", raw, optional + 0)[0] != 0x10B:
        raise Blocked("HOST_EXECUTABLE_UNEXPECTED",
                      f"{exe_path} is not the 32-bit host image")
    image_base = struct.unpack_from("<I", raw, optional + 28)[0]
    sections_start = optional + optional_size
    sections = []
    for index in range(section_count):
        offset = sections_start + index * 0x28
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", raw, offset + 8)
        sections.append((virtual_address, max(virtual_size, raw_size),
                         raw_pointer, raw_size))

    def read_va(rva: int, size: int) -> bytes:
        for virtual_address, span, raw_pointer, raw_size in sections:
            if virtual_address <= rva < virtual_address + min(span, raw_size):
                start = raw_pointer + rva - virtual_address
                return raw[start:start + size]
        raise Blocked("HOST_PREFIX_TABLE_UNMAPPED",
                      f"VA 0x{rva + image_base:08X} is not in a raw-backed section")

    start_rva = HOST_PREFIX_TABLE_VA - image_base
    end_rva = HOST_PREFIX_TABLE_END_VA - image_base
    if end_rva <= start_rva or (end_rva - start_rva) % HOST_PREFIX_STRIDE:
        raise Blocked("HOST_PREFIX_TABLE_UNEXPECTED",
                      "the prefix table bounds do not cover whole 0x14-byte slots")
    table = read_va(start_rva, end_rva - start_rva)
    slots: List[Dict[str, Any]] = []
    seen: set = set()
    for index in range(len(table) // HOST_PREFIX_STRIDE):
        name_bytes = table[index * HOST_PREFIX_STRIDE:
                            index * HOST_PREFIX_STRIDE + HOST_PREFIX_NAME_BYTES]
        name = name_bytes.split(b"\0", 1)[0].decode("latin-1").strip()
        if not name:
            raise Blocked("HOST_PREFIX_TABLE_UNEXPECTED",
                          f"prefix slot {index} has no inline nation name")
        code = name.casefold()
        if code in seen:
            raise Blocked("HOST_PREFIX_TABLE_UNEXPECTED",
                          f"prefix table names {code!r} twice")
        seen.add(code)
        slots.append({
            "slot_index": index,
            "nation": name,
            "slot_va": f"0x{HOST_PREFIX_TABLE_VA + index * HOST_PREFIX_STRIDE:08X}",
            "native_basename": f"{NATIVE_PREFIX}{name}{NATIVE_EXTENSION}",
        })
    return slots


def nation_manifest(title: str) -> List[Dict[str, Any]]:
    """The source title's own nation rows, in nation-index order.

    ``aio/db/nations/<title>.json`` is the verified table of the title's nations
    (index, source string id, ``resource_code``); the consumer's request name is
    built from that same ``resource_code``, so the list is derived from the
    title instead of a hardcoded pair of nation names.
    """
    path = AIO_ROOT / "db" / "nations" / f"{title.casefold()}.json"
    if not path.is_file():
        raise Blocked("SOURCE_NATION_TABLE_MISSING",
                      f"the source-title nation table is missing: {path}")
    rows = load_json(path)
    if not isinstance(rows, list) or not rows:
        raise Blocked("SOURCE_NATION_TABLE_INVALID", f"{path} is not a non-empty array")
    nations: List[Dict[str, Any]] = []
    seen: set = set()
    for row in rows:
        if not isinstance(row, dict):
            raise Blocked("SOURCE_NATION_TABLE_INVALID", f"{path} has a non-object nation row")
        code = str(row.get("resource_code") or "").strip().casefold()
        index = row.get("nation_index")
        if not code or type(index) is not int:
            raise Blocked("SOURCE_NATION_TABLE_INVALID",
                          f"{path} row has no resource_code/nation_index: {row!r}")
        if code in seen:
            raise Blocked("SOURCE_NATION_TABLE_INVALID",
                          f"{path} names nation {code!r} twice")
        seen.add(code)
        nations.append({
            "nation": code,
            "nation_index": index,
            "nation_name": row.get("name"),
            "evidence": row.get("evidence"),
            "native_basename": f"{NATIVE_PREFIX}{code}{NATIVE_EXTENSION}",
        })
    nations.sort(key=lambda item: item["nation_index"])
    return nations


def _select_exact(entries: Dict[str, List[Dict[str, Any]]], lookup: str) -> Dict[str, Any]:
    """Resolve one exact native basename with the established CMBS selection rule."""
    resolution = resource_source(lookup, entries, {})
    if resolution.get("status") != "SOURCE_ARCHIVE_ENTRY":
        raise Blocked("SOURCE_SOLDIER_NAMES_ENTRY_MISSING",
                      f"no source archive carries the exact basename {lookup!r}")
    selected_resolution = apply_cmbs_archive_selection(resolution)
    selected = selected_resolution.get("selected_source_match")
    if not isinstance(selected, dict):
        status = selected_resolution.get("archive_selection",
                                         "SOURCE_SOLDIER_NAMES_SELECTION_UNRESOLVED")
        raise Blocked(str(status),
                      f"source list {lookup!r} has candidates whose native selection is "
                      f"unresolved ({status})")
    return {
        "source_matches": resolution.get("source_matches") or [],
        "selected": selected,
        "archive_selection": selected_resolution.get("archive_selection"),
        "archive_selection_evidence": selected_resolution.get("archive_selection_evidence"),
    }


def _list_summary(payload: bytes, lookup: str) -> Dict[str, Any]:
    """Structural facts the text list must show, without rewriting its content."""
    if not payload:
        raise Blocked("SOURCE_SOLDIER_NAMES_EMPTY", f"{lookup} is empty")
    if b"\0" in payload:
        raise Blocked("SOURCE_SOLDIER_NAMES_EMBEDDED_NUL",
                      f"{lookup} carries a NUL byte; the source list is text lines, not a blob")
    try:
        text = payload.decode("utf-8")
        encoding = "utf-8"
    except UnicodeDecodeError:
        text = payload.decode("latin-1")
        encoding = "latin-1"
    lines = text.splitlines()
    if not lines or not lines[0].strip():
        raise Blocked("SOURCE_SOLDIER_NAMES_NO_HEADER",
                      f"{lookup} does not begin with a name-list header line")
    return {
        "encoding": encoding,
        "line_count": len(lines),
        "first_line": lines[0],
        "crlf_count": payload.count(b"\r\n"),
        "byte_order_mark": payload.startswith(b"\xef\xbb\xbf"),
    }


def _repo_relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def materialize(source_manifest_path: Path, host_manifest_path: Path) -> Dict[str, Any]:
    """Copy every soldier-name list the host startup loader will request.

    The consumer requests one unprefixed basename per host prefix slot, so the
    demand is the host prefix table itself (16 slot names read from the host
    executable), not the source nation table and not any archive basename.  A
    slot is answered by the host's own archive entry when that exact basename
    exists, otherwise by the exact source entry under the same basename, and a
    slot neither side answers stays absent (the native loader skips it).  The
    source nation table only describes the source title's own slots; it is
    reported as ``source_nations`` and never widens or narrows the demand.
    """
    source_manifest = load_json(source_manifest_path)
    source_title = str(source_manifest.get("source_title") or "").strip()
    if not source_title:
        raise Blocked("SOURCE_MANIFEST_TITLE",
                      f"{source_manifest_path} declares no source_title")
    host_source = load_json(host_manifest_path)
    host_title = str(host_source.get("source_title") or "").strip()
    if not host_title:
        raise Blocked("HOST_MANIFEST_TITLE",
                      f"{host_manifest_path} declares no source_title")
    entries, toc_cache, indexed = _archive_index(source_manifest)
    host_entries, _host_toc, host_indexed = _archive_index(host_source)
    exe_path = host_executable(host_source)
    host_slots = host_nation_prefixes(exe_path)
    source_nations = nation_manifest(source_title)
    source_codes = {item["nation"].casefold(): item for item in source_nations}

    demanded: List[Dict[str, Any]] = []
    for slot in host_slots:
        nation = source_codes.get(slot["nation"].casefold())
        demanded.append({
            "nation": slot["nation"],
            "native_basename": slot["native_basename"],
            "host_prefix_slot": slot,
            "source_nation": None if nation is None else {
                key: nation[key] for key in ("nation", "nation_index", "nation_name",
                                             "evidence")},
        })
    # Only a slot one of the source title's own nations answers can be a source
    # demand; the rest are other titles' slots the shared host loader also
    # walks, and this import neither serves nor owns them.
    source_demanded = [item for item in demanded if item["source_nation"] is not None]
    foreign_slots = [item for item in demanded if item["source_nation"] is None]
    source_without_slot = [
        item for item in source_nations
        if item["nation"].casefold() not in {slot["nation"].casefold() for slot in host_slots}]

    assets: List[Dict[str, Any]] = []
    already_served: List[Dict[str, Any]] = []
    absent: List[Dict[str, Any]] = []
    for nation in source_demanded:
        basename = nation["native_basename"]
        if basename.casefold() in host_entries:
            already_served.append({
                **nation,
                "reason": ("the host already indexes this exact basename; its own list "
                           "answers the startup request and is left untouched"),
                "host_matches": host_entries[basename.casefold()],
            })
            continue
        if basename.casefold() not in entries:
            absent.append({
                **nation,
                "reason": ("neither the host archive set nor the source archive set carries "
                           "this basename; nothing is copied and the startup loader skips "
                           "that single slot"),
            })
            continue
        selection = _select_exact(entries, basename)
        selected = selection["selected"]
        try:
            payload = exact_entry_bytes(selected, toc_cache)
        except (OSError, ValueError) as exc:
            raise Blocked("SOURCE_SOLDIER_NAMES_READ_ERROR", str(exc)) from None
        summary = _list_summary(payload, basename)
        assets.append({
            **nation,
            "directory": NATIVE_DIRECTORY,
            "target_filename": basename,
            "payload": payload,
            "size_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "text": summary,
            "source_archive": selected.get("archive"),
            "source_archive_path": selected.get("archive_path"),
            "source_virtual_path": selected.get("virtual_path"),
            "source_offset": selected.get("offset"),
            "source_size": selected.get("size"),
            "source_matches": selection["source_matches"],
            "archive_selection": selection.get("archive_selection"),
            "archive_selection_evidence": selection.get("archive_selection_evidence"),
        })
    if not assets and not absent:
        raise Blocked("SOURCE_SOLDIER_NAMES_NOTHING_TO_COPY",
                      "every demanded nation list is already served by the host archive set: "
                      + ", ".join(item["native_basename"] for item in already_served))
    return {
        "schema": CATALOG_SCHEMA,
        "source_title": source_title.upper(),
        "native_contract": {
            "consumer": NATION_TABLE_SITE,
            "missing_member": MISSING_MEMBER_SKIP,
            "directory": NATIVE_DIRECTORY,
            "basename_pattern": f"{NATIVE_PREFIX}<nation>{NATIVE_EXTENSION}",
            "entry_name_rule": ("the archive entry is the exact unprefixed basename; the "
                                "request carries no namespace and no path"),
            "scope": ("soldier-name list TEXT only; not voice audio, speaker identity or "
                      "any serialized personnel field"),
            "host_prefix_table": {
                "host_executable": str(exe_path),
                "va_range": f"0x{HOST_PREFIX_TABLE_VA:08X}..0x{HOST_PREFIX_TABLE_END_VA:08X}",
                "stride": HOST_PREFIX_STRIDE,
                "slots": [slot["nation"] for slot in host_slots],
            },
            "demand_rule": ("one request per host prefix slot whose nation name is one "
                            "of the source title's own nation codes: the host's own "
                            "archive entry when it carries that exact basename, "
                            "otherwise the source entry with the same basename, "
                            "otherwise the slot stays absent and the native loader "
                            "skips it; other titles' slots are neither served nor "
                            "claimed"),
        },
        "demanded_nations": [item["nation"] for item in source_demanded],
        "served_from_source": [item["nation"] for item in assets],
        "source_nations": source_nations,
        "source_nations_without_host_slot": source_without_slot,
        "foreign_host_slots": [{"nation": item["nation"],
                                "native_basename": item["native_basename"]}
                               for item in foreign_slots],
        "already_served_by_host": already_served,
        "absent_from_source_and_host": absent,
        "assets": assets,
        "source_manifest": str(Path(source_manifest_path).resolve()),
        "host_manifest": str(Path(host_manifest_path).resolve()),
        "host_prefix_table": {
            "host_executable": str(exe_path),
            "slots": host_slots,
        },
        "source_archives_indexed": indexed,
        "host_archives_indexed": host_indexed,
        "install_contract": {
            "pack_path": f"assets/archives/{ARCHIVE_NAME}",
            "install_rel_path": f"Data/{ARCHIVE_NAME}",
            "reason": ("the engine Data archive scan registers BRZ members at startup; the "
                       "middleware does not copy archives, so the manifest declares the "
                       "archive path and the install stage copies it whole"),
        },
        "runtime_ready": False,
        "note": ("offline materialization: it proves each entry's exact source bytes under "
                 "the native basename, never that the host displays the names"),
    }


def build_archive(assets_dir: Path, assets: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Pack the copied lists into their own BRZ and re-parse the written TOC."""
    assets_dir = Path(assets_dir)
    archive_path = assets_dir / "archives" / ARCHIVE_NAME
    files = []
    for asset in assets:
        path = assets_dir / "text" / asset["target_filename"]
        if not path.is_file():
            raise Blocked("PRODUCED_ASSET_MISSING", f"materializer did not write {path}")
        files.append((str(path), asset["target_filename"]))
    entry_count, toc_size, _sentinel, _written = create_brz_from_files(
        files, str(archive_path))
    with archive_path.open("rb") as stream:
        version, count, disk_toc_size, disk_entries = parse_brz_toc(stream)
    if version != 0:
        raise Blocked("PRODUCED_ARCHIVE_FORMAT_UNEXPECTED",
                      f"{ARCHIVE_NAME} writes BRZ format version {version}, not 0")
    if count != entry_count or disk_toc_size != toc_size:
        raise Blocked("PRODUCED_ARCHIVE_REPARSE_MISMATCH",
                      f"{ARCHIVE_NAME} writer reported {entry_count} entries / toc {toc_size}, "
                      f"but the on-disk TOC reads {count} entries / toc {disk_toc_size}")
    by_key: Dict[str, Dict[str, Any]] = {}
    with archive_path.open("rb") as stream:
        for entry in disk_entries:
            if entry["dir"]:
                raise Blocked("PRODUCED_ARCHIVE_ENTRY_HAS_DIRECTORY",
                              f"{ARCHIVE_NAME} entry {entry['name']!r} carries directory "
                              f"{entry['dir']!r}; the native request has none")
            key = entry["name"].casefold()
            if key in by_key:
                raise Blocked("PRODUCED_ARCHIVE_CASE_COLLISION",
                              f"{ARCHIVE_NAME} carries entries that differ only by case: "
                              f"{entry['name']!r}")
            stream.seek(entry["offset"])
            payload = stream.read(entry["size"])
            if len(payload) != entry["size"]:
                raise Blocked("PRODUCED_ARCHIVE_SHORT_READ",
                              f"{ARCHIVE_NAME} entry {entry['name']!r} yields {len(payload)} of "
                              f"{entry['size']} bytes")
            by_key[key] = {
                "name": entry["name"],
                "size": entry["size"],
                "offset": entry["offset"],
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
    if len(by_key) != count:
        raise Blocked("PRODUCED_ARCHIVE_REPARSE_MISMATCH",
                      f"{ARCHIVE_NAME} on-disk TOC lists {count} entries but {len(by_key)} "
                      "distinct basenames were read")
    entries = list(by_key.values())
    for asset in assets:
        entry = by_key.get(asset["target_filename"].casefold())
        if entry is None:
            raise Blocked("PRODUCED_ARCHIVE_ENTRY_MISSING",
                          f"{ARCHIVE_NAME} carries no entry {asset['target_filename']!r}")
        if entry["size"] != asset["size_bytes"] or entry["sha256"] != asset["sha256"]:
            raise Blocked(
                "PRODUCED_ARCHIVE_PAYLOAD_MISMATCH",
                f"{ARCHIVE_NAME} entry {entry['name']!r} carries {entry['size']} B "
                f"{entry['sha256']}, not the source bytes {asset['size_bytes']} B "
                f"{asset['sha256']}")
    return {
        "archive": {
            "pack_path": f"assets/archives/{ARCHIVE_NAME}",
            "install_rel_path": f"Data/{ARCHIVE_NAME}",
            "format_version": 0,
            "entry_count": entry_count,
            "toc_size": toc_size,
            "size_bytes": archive_path.stat().st_size,
            "sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest(),
            "verified_by": ("brz_tool.parse_brz_toc reparse: entry names equal the native "
                            "request basenames and every payload size/sha256 equals the "
                            "selected source archive entry"),
        },
        "entries": entries,
        "archive_path": str(archive_path),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Copy the CMBS soldier-name list TEXT files the host request still "
                    "needs into their own native-key Data archive.")
    parser.add_argument("--source-manifest", type=Path, required=True,
                        help="source resource manifest (cmbs_to_cmsf2.json)")
    parser.add_argument("--host-manifest", type=Path, required=True,
                        help="host archive-set manifest (cmsf2_to_cmsf2.json); a demanded "
                             "basename it already carries is left to the host")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--build-archive", action="store_true",
                        help=f"after copying, pack the lists into {ARCHIVE_NAME} and verify "
                             "the on-disk TOC")
    args = parser.parse_args(argv)

    output_dir = args.output_dir.resolve()
    try:
        catalog = materialize(args.source_manifest, args.host_manifest)
        for asset in catalog["assets"]:
            target = output_dir / "text" / asset["target_filename"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(asset["payload"])
        built = build_archive(output_dir, catalog["assets"]) if args.build_archive else None
    except Blocked as exc:
        print(json.dumps({"blocked": {"status": exc.status, "detail": exc.detail}},
                         ensure_ascii=False))
        return 2
    for asset in catalog["assets"]:
        del asset["payload"]
    catalog["local_paths"] = [_repo_relative(output_dir / "text" / asset["target_filename"])
                              for asset in catalog["assets"]]
    if built is not None:
        catalog["archive"] = built["archive"]
        catalog["archive_entries"] = built["entries"]
    write_json(output_dir / "soldier_names.json", catalog)
    print(json.dumps({
        "schema": catalog["schema"],
        "demanded_nations": catalog["demanded_nations"],
        "assets": [asset["native_basename"] for asset in catalog["assets"]],
        "already_served_by_host": [item["native_basename"]
                                   for item in catalog["already_served_by_host"]],
        "absent": [item["native_basename"]
                   for item in catalog["absent_from_source_and_host"]],
        "archive": catalog.get("archive"),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
