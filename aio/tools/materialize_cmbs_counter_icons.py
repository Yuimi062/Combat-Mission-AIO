#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Materialize the source-title icons a converted counter-category document demands.

The CMSF2 counter panel (``FUN_007311E0``) builds each row's image request from
the fixed prefix ``"special equipment "`` plus the NUL-terminated text at the
counter view's ``+0x07``; ``FUN_00607C60`` then appends ``".bmp"`` and opens the
result through the engine asset resolver.  A CMBS counter category whose
(Name, flags, icon) tuple has no host category therefore cannot keep the source
icon text: the source and host icons are name-identical but not pixel-identical,
so the native request would silently load the host bitmap.

This producer drives the real demand from a produced
``aio.ammo-private-counter-categories.v1`` document.  For every row it:

  * reads the row's own ``icon`` text and derives the native lookup basename
    (``special equipment <icon>.bmp``);
  * selects that exact basename from the indexed source-title BRZ archives with
    the same native rule other asset producers use
    (``build_resource_manifest.resource_source`` +
    ``apply_cmbs_archive_selection``: case-folded basename key, greatest
    case-folded archive path; a zero-offset or non-ASCII tie refuses selection);
  * copies the exact archive bytes unchanged, checks the BMP header, and records
    the source archive/offset/size/sha256;
  * rewrites only the 25-byte icon window (``+0x07..+0x1F``) of the row to a
    namespaced request stem and leaves every other control byte untouched;
  * emits the images, an ``aio.cmbs.counter-icons.v1`` catalog with a
    pack-asset index, and a patched counter document with the same schema.

A row whose source icon cannot be selected or read blocks the run (exit 1): the
host bitmap is never kept as a silent fallback.  Missing entries and selection
or read anomalies keep distinct statuses in the report.

No game process, renderer or GL context is used.  The emitted archive is a real
BRZ built with ``brz_tool.create_brz`` and re-parsed here; the archive entry
name is the exact string the native consumer assembles.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
AIO_ROOT = TOOLS_DIR.parent
REPO_ROOT = AIO_ROOT.parent
sys.path.insert(0, str(TOOLS_DIR))

from brz_tool import create_brz, parse_brz_toc  # noqa: E402
from build_resource_manifest import (  # noqa: E402
    apply_cmbs_archive_selection,
    index_archive,
    resource_source,
)
from materialize_cmbs_bmp2m_slice import exact_entry_bytes, toc_entries_from_index  # noqa: E402

CATALOG_SCHEMA = "aio.cmbs.counter-icons.v1"
COUNTER_SCHEMA = "aio.ammo-private-counter-categories.v1"
ROW_STRIDE = 0x24
NAME_OFFSET = 0x00
ICON_OFFSET = 0x07
TRAILING_OFFSET = 0x20
ICON_WINDOW_BYTES = TRAILING_OFFSET - ICON_OFFSET  # 25
MAX_TOKEN_BYTES = ICON_WINDOW_BYTES - 1  # 24 including the NUL terminator
NATIVE_REQUEST_PREFIX = "special equipment "
NATIVE_EXTENSION = ".bmp"
def _title_prefix(source_title: str) -> str:
    """The pack's mandatory namespace prefix for this title."""
    title = "".join(ch for ch in source_title.strip().lower() if ch.isalnum())
    if not title:
        raise Blocked("SOURCE_TITLE_EMPTY", "the counter document has no usable source_title")
    return f"aio_{title}_"
SAFE_TOKEN = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
FORBIDDEN_SLUG = set('<>:"/\\|?*.')
DEFAULT_MANIFEST_DIR = AIO_ROOT / "db" / "derived" / "resource_manifests"


class Blocked(Exception):
    """One demanded icon cannot be produced; carries a machine-readable status."""

    def __init__(self, status: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def _repo_relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def _archive_index(manifest: Dict[str, Any]) -> Tuple[Dict[str, List[Dict[str, Any]]],
                                                      Dict[str, List[Dict[str, Any]]],
                                                      List[Dict[str, Any]]]:
    """Index every archive the manifest lists, keyed by case-folded basename."""
    entries: Dict[str, List[Dict[str, Any]]] = {}
    toc_cache: Dict[str, List[Dict[str, Any]]] = {}
    indexed: List[Dict[str, Any]] = []
    for archive_info in manifest.get("archives_indexed") or []:
        archive_path = Path(str(archive_info.get("archive_path", "")))
        if not archive_path.is_file():
            raise Blocked(
                "SOURCE_ARCHIVE_UNAVAILABLE",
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


def _select_exact(entries: Dict[str, List[Dict[str, Any]]], lookup: str) -> Dict[str, Any]:
    """Resolve one exact native basename with the established CMBS rule."""
    resolution = resource_source(lookup, entries, {})
    if resolution.get("status") != "SOURCE_ARCHIVE_ENTRY":
        raise Blocked(
            "SOURCE_ICON_ENTRY_MISSING",
            f"no source archive carries the exact icon basename {lookup!r}")
    selected_resolution = apply_cmbs_archive_selection(resolution)
    selected = selected_resolution.get("selected_source_match")
    if not isinstance(selected, dict):
        status = selected_resolution.get("archive_selection",
                                         "SOURCE_ICON_SELECTION_UNRESOLVED")
        raise Blocked(str(status),
                      f"source icon {lookup!r} has candidates whose native selection is "
                      f"unresolved ({status})")
    return {
        "source_matches": resolution.get("source_matches") or [],
        "selected": selected,
        "archive_selection": selected_resolution.get("archive_selection"),
        "archive_selection_evidence": selected_resolution.get("archive_selection_evidence"),
    }


def _bmp_summary(payload: bytes, label: str) -> Dict[str, Any]:
    if len(payload) < 54:
        raise Blocked("SOURCE_ICON_BMP_INVALID", f"{label} is shorter than a BMP header")
    if payload[:2] != b"BM":
        raise Blocked("SOURCE_ICON_BMP_INVALID", f"{label} does not begin with 'BM'")
    file_size, = struct.unpack_from("<I", payload, 2)
    off_bits, = struct.unpack_from("<I", payload, 10)
    dib_size, = struct.unpack_from("<I", payload, 14)
    width, height = struct.unpack_from("<ii", payload, 18)
    planes, bit_count = struct.unpack_from("<HH", payload, 26)
    compression, = struct.unpack_from("<I", payload, 30)
    image_size, = struct.unpack_from("<I", payload, 34)
    if file_size != len(payload):
        raise Blocked(
            "SOURCE_ICON_BMP_INVALID",
            f"{label} declares bfSize {file_size} but the archive entry is {len(payload)} bytes")
    if dib_size < 40 or width <= 0 or height == 0 or planes != 1 or compression != 0:
        raise Blocked(
            "SOURCE_ICON_BMP_INVALID",
            f"{label} has an unsupported DIB header (dib {dib_size}, {width}x{height}, "
            f"planes {planes}, compression {compression})")
    if bit_count not in (24, 32):
        raise Blocked(
            "SOURCE_ICON_BMP_INVALID",
            f"{label} is {bit_count} bpp; the verified special-equipment icons are 24/32 bpp")
    row_bytes = ((width * bit_count + 31) // 32) * 4
    required = off_bits + row_bytes * abs(height)
    if off_bits < 14 + dib_size or len(payload) < required:
        raise Blocked(
            "SOURCE_ICON_BMP_INVALID",
            f"{label} is truncated for its {width}x{height}x{bit_count} geometry "
            f"({len(payload)} < {required})")
    return {
        "bf_size": file_size,
        "off_bits": off_bits,
        "dib_size": dib_size,
        "width": width,
        "height": height,
        "planes": planes,
        "bit_count": bit_count,
        "compression": compression,
        "image_size_field": image_size,
        "pixel_bytes_from_off_bits": len(payload) - off_bits,
    }


def _derive_token(source_title: str, icon_text: str, lookup: str) -> Tuple[str, str]:
    """Derive a stable, collision-checked request stem that fits the window.

    The stem is the source icon text with whitespace removed under the pack's
    ``aio_<title>_`` prefix.  This is not truncation: when the readable stem
    cannot fit the 25-byte window, the key switches to a deterministic digest of
    the full source identity (title + native lookup basename) instead of cutting
    the name.  The caller must still verify uniqueness across the run.
    """
    if not icon_text:
        raise Blocked("SOURCE_ICON_TEXT_EMPTY", "the row has no source icon text")
    try:
        icon_text.encode("latin-1")
    except UnicodeEncodeError:
        raise Blocked("SOURCE_ICON_TEXT_NON_ASCII",
                      f"icon text {icon_text!r} is not a latin-1 archive basename") from None
    prefix = _title_prefix(source_title)
    slug = "".join(ch for ch in icon_text.lower() if ch not in " \t")
    if not slug or any(ch in FORBIDDEN_SLUG or ord(ch) < 0x20 for ch in slug):
        slug = ""
    if slug:
        token = f"{prefix}{slug}"
        if len(token) <= MAX_TOKEN_BYTES and SAFE_TOKEN.match(token):
            return token, "source_icon_stem_without_whitespace"
    digest = hashlib.sha256(
        f"{source_title.casefold()}\0{lookup.casefold()}".encode("latin-1")).hexdigest()[:12]
    token = f"{prefix}{digest}"
    if len(token) > MAX_TOKEN_BYTES:
        raise Blocked("ICON_TOKEN_TOO_LONG",
                      f"derived token {token!r} exceeds the {MAX_TOKEN_BYTES}-byte window")
    return token, "sha256_of_source_title_and_lookup_basename"


def _patch_row(raw: bytes, token: str) -> Tuple[bytes, str]:
    if len(raw) != ROW_STRIDE:
        raise Blocked("COUNTER_ROW_SIZE_INVALID",
                      f"counter row is {len(raw)} bytes, expected {ROW_STRIDE}")
    try:
        encoded = token.encode("ascii")
    except UnicodeEncodeError:
        raise Blocked("ICON_TOKEN_NON_ASCII", f"token {token!r} is not ASCII") from None
    if len(encoded) + 1 > ICON_WINDOW_BYTES:
        raise Blocked("ICON_TOKEN_TOO_LONG",
                      f"token {token!r} plus NUL exceeds the {ICON_WINDOW_BYTES}-byte window")
    if b"\0" in encoded:
        raise Blocked("ICON_TOKEN_EMBEDS_NUL", f"token {token!r} carries a NUL byte")
    patched = bytearray(raw)
    patched[ICON_OFFSET:TRAILING_OFFSET] = encoded + b"\0" * (ICON_WINDOW_BYTES - len(encoded))
    if bytes(patched[:ICON_OFFSET]) != raw[:ICON_OFFSET]:
        raise AssertionError("icon patch changed control bytes before +0x07")
    if bytes(patched[TRAILING_OFFSET:]) != raw[TRAILING_OFFSET:]:
        raise AssertionError("icon patch changed the +0x20 trailing dword")
    return bytes(patched), patched[ICON_OFFSET:TRAILING_OFFSET].hex()


def _read_document(path: Path) -> Dict[str, Any]:
    document = load_json(path)
    if not isinstance(document, dict) or document.get("schema") != COUNTER_SCHEMA:
        raise Blocked("COUNTER_DOCUMENT_SCHEMA",
                      f"{path} is not a {COUNTER_SCHEMA} document")
    for key, expected in (("row_stride_bytes", ROW_STRIDE),
                          ("native_row_count", 38)):
        if int(document.get(key, -1)) != expected:
            raise Blocked("COUNTER_DOCUMENT_GEOMETRY",
                          f"{path} declares {key}={document.get(key)!r}, expected {expected}")
    layout = document.get("view_layout") or {}
    if layout.get("icon_offset") != "+0x07" or layout.get("trailing_dword_offset") != "+0x20":
        raise Blocked("COUNTER_DOCUMENT_GEOMETRY",
                      f"{path} view_layout does not declare the +0x07/+0x20 icon window")
    rows = document.get("rows")
    if not isinstance(rows, list):
        raise Blocked("COUNTER_DOCUMENT_ROWS", f"{path} carries no rows array")
    return document


def _host_observation(host_entries: Optional[Dict[str, List[Dict[str, Any]]]],
                      host_toc: Optional[Dict[str, List[Dict[str, Any]]]],
                      lookup: str) -> Dict[str, Any]:
    """Record whether the host has the same basename and whether its bytes differ."""
    if not host_entries:
        return {"checked": False, "reason": "host_archive_index_not_built"}
    resolution = resource_source(lookup, host_entries, {})
    if resolution.get("status") != "SOURCE_ARCHIVE_ENTRY":
        return {"checked": True, "present": False,
                "status": resolution.get("status")}
    selected = apply_cmbs_archive_selection(resolution).get("selected_source_match")
    if not isinstance(selected, dict):
        return {"checked": True, "present": True,
                "selection": "UNRESOLVED",
                "source_matches": [
                    {"archive": m.get("archive"), "virtual_path": m.get("virtual_path")}
                    for m in resolution.get("source_matches") or []]}
    try:
        payload = exact_entry_bytes(selected, host_toc or {})
    except (OSError, ValueError) as exc:
        return {"checked": True, "present": True, "selection": "READ_ERROR",
                "error": str(exc)}
    return {
        "checked": True,
        "present": True,
        "selection": "CMBS_NATIVE_CASEFOLD_LEXICOGRAPHIC_MAX_FULL_ARCHIVE_PATH",
        "archive": selected.get("archive"),
        "virtual_path": selected.get("virtual_path"),
        "offset": int(selected["offset"]),
        "size": int(selected["size"]),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def _source_icon_inventory(entries: Dict[str, List[Dict[str, Any]]],
                           toc_cache: Dict[str, List[Dict[str, Any]]],
                           demanded_lookups: set[str]) -> List[Dict[str, Any]]:
    """List every indexed source entry under the special-equipment icon directory.

    This is derived from the real TOC, not a fixed list.  It records which of
    those files a demand row references so a name that the source view text does
    not spell like a real file is visible instead of being guessed.
    """
    inventory: List[Dict[str, Any]] = []
    for matches in entries.values():
        for match in matches:
            virtual_path = str(match.get("virtual_path", ""))
            if "/special equipment icons/" not in virtual_path.lower():
                continue
            if not str(match.get("filename", "")).lower().startswith(
                    NATIVE_REQUEST_PREFIX):
                continue
            record = {
                "filename": match.get("filename"),
                "virtual_path": virtual_path,
                "archive": match.get("archive"),
                "archive_path": match.get("archive_path"),
                "offset": int(match["offset"]),
                "size": int(match["size"]),
                "demanded": str(match.get("filename", "")).casefold()
                           in demanded_lookups,
            }
            try:
                payload = exact_entry_bytes(match, toc_cache)
                record["sha256"] = hashlib.sha256(payload).hexdigest()
            except (OSError, ValueError) as exc:
                record["sha256"] = None
                record["read_error"] = str(exc)
            inventory.append(record)
    inventory.sort(key=lambda item: (str(item["virtual_path"]).casefold(),
                                     str(item["archive"]).casefold()))
    return inventory


def materialize(document_path: Path, *, source_manifests: Dict[str, Path],
                host_manifest: Optional[Path], output_dir: Path,
                textures_dir: Path,
                pack_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    document = _read_document(document_path)
    source_title = str(document.get("source_title") or "").strip()
    if not source_title:
        raise Blocked("COUNTER_DOCUMENT_SOURCE_TITLE",
                      f"{document_path} has no source_title")
    manifest_path = source_manifests.get(source_title.casefold())
    if manifest_path is None:
        raise Blocked(
            "SOURCE_MANIFEST_MISSING",
            f"no source resource manifest was supplied for title {source_title!r}")
    source_manifest = load_json(manifest_path)
    if str(source_manifest.get("source_title", "")).casefold() != source_title.casefold():
        raise Blocked(
            "SOURCE_MANIFEST_TITLE_MISMATCH",
            f"{manifest_path} declares {source_manifest.get('source_title')!r}, "
            f"the counter document says {source_title!r}")
    entries, toc_cache, indexed = _archive_index(source_manifest)

    host_entries = None
    host_toc = None
    host_indexed: List[Dict[str, Any]] = []
    if host_manifest is not None:
        host_source = load_json(host_manifest)
        host_entries, host_toc, host_indexed = _archive_index(host_source)

    final_textures_dir = output_dir / "assets" / "textures"
    textures_dir.mkdir(parents=True, exist_ok=True)

    rows_out: List[Dict[str, Any]] = []
    blocked_out: List[Dict[str, Any]] = []
    assets: List[Dict[str, Any]] = []
    seen_tokens: Dict[str, Dict[str, Any]] = {}
    seen_lookups: Dict[str, Dict[str, Any]] = {}
    patched_document = json.loads(json.dumps(document))

    for row_index, row in enumerate(document["rows"]):
        if not isinstance(row, dict):
            blocked_out.append({"status": "COUNTER_ROW_NOT_OBJECT",
                                "row_index": row_index})
            continue
        category = row.get("source_category")
        try:
            category_value = int(category)
        except (TypeError, ValueError):
            raise Blocked("COUNTER_ROW_CATEGORY_INVALID",
                          f"row {row.get('ordinal')!r} has no integer source_category") from None
        icon_text = row.get("icon")
        if not isinstance(icon_text, str):
            blocked_out.append({
                "source_category": category_value,
                "status": "SOURCE_ICON_TEXT_MISSING",
                "detail": "row carries no icon text",
            })
            continue
        lookup = f"{NATIVE_REQUEST_PREFIX}{icon_text}{NATIVE_EXTENSION}"
        try:
            raw_hex = row.get("raw_hex")
            if not isinstance(raw_hex, str) or len(raw_hex) != ROW_STRIDE * 2:
                raise Blocked("COUNTER_ROW_HEX_LENGTH",
                              f"category {category_value} raw_hex is not {ROW_STRIDE * 2} "
                              "hex characters")
            raw = bytes.fromhex(raw_hex)
            if len(raw) != ROW_STRIDE:
                raise Blocked("COUNTER_ROW_HEX_LENGTH",
                              f"category {category_value} raw_hex decodes to {len(raw)} bytes")
            window_text = raw[ICON_OFFSET:TRAILING_OFFSET].split(b"\0", 1)[0]
            try:
                window_icon = window_text.decode("latin-1")
            except UnicodeDecodeError:
                raise Blocked("COUNTER_ROW_ICON_NOT_LATIN1",
                              f"category {category_value} icon bytes are not latin-1") from None
            if window_icon != icon_text:
                raise Blocked("COUNTER_ROW_ICON_MISMATCH",
                              f"category {category_value} declares icon {icon_text!r} but "
                              f"its raw row carries {window_icon!r}")
            token, token_rule = _derive_token(source_title, icon_text, lookup)
            target_filename = f"{NATIVE_REQUEST_PREFIX}{token}{NATIVE_EXTENSION}"
            if host_entries and target_filename.casefold() in host_entries:
                raise Blocked(
                    "ICON_TOKEN_COLLIDES_WITH_HOST_ASSET",
                    f"derived target basename {target_filename!r} already exists in a host "
                    "archive; the namespaced stem must not shadow a host asset")
            if token in seen_tokens:
                previous = seen_tokens[token]
                if previous["lookup"] != lookup:
                    raise Blocked(
                        "ICON_TOKEN_COLLISION",
                        f"token {token!r} maps both {previous['lookup']!r} and {lookup!r}")
                selection = previous["selection"]
                bmp = previous["bmp"]
                sha = previous["sha256"]
                payload_hash = sha
                token_rule = previous["token_rule"]
            else:
                selection = _select_exact(entries, lookup)
                selected = selection["selected"]
                try:
                    payload = exact_entry_bytes(selected, toc_cache)
                except (OSError, ValueError) as exc:
                    raise Blocked("SOURCE_ICON_READ_ERROR", str(exc)) from None
                bmp = _bmp_summary(payload, lookup)
                sha = hashlib.sha256(payload).hexdigest()
                payload_hash = sha
                seen_lookups.setdefault(lookup.casefold(), {
                    "lookup": lookup, "sha256": sha})
                if seen_lookups[lookup.casefold()]["sha256"] != sha:
                    raise Blocked(
                        "SOURCE_ICON_BASENAME_AMBIGUITY",
                        f"{lookup!r} resolved to different bytes in one run")
            if payload_hash is None:
                raise AssertionError("missing payload digest")
            if token not in seen_tokens:
                seen_tokens[token] = {
                    "lookup": lookup, "selection": selection, "bmp": bmp,
                    "sha256": sha, "token_rule": token_rule,
                }
            target_filename = f"{NATIVE_REQUEST_PREFIX}{token}{NATIVE_EXTENSION}"
            target_path = textures_dir / target_filename
            if target_path.exists():
                existing = hashlib.sha256(target_path.read_bytes()).hexdigest()
                if existing != sha:
                    raise Blocked(
                        "TARGET_ASSET_BYTES_CONFLICT",
                        f"{target_filename} already holds different bytes")
            else:
                # Re-read the exact entry rather than trusting a cached payload:
                # the copy is bounded and validated by exact_entry_bytes.
                payload = exact_entry_bytes(selection["selected"], toc_cache)
                target_path.write_bytes(payload)
            patched_raw, window_hex = _patch_row(raw, token)
            host_observation = _host_observation(host_entries, host_toc, lookup)
            if host_observation.get("sha256") is not None:
                host_observation["pixels_identical_to_source"] = (
                    host_observation["sha256"] == sha)
            binding = {
                "source_title": source_title,
                "source_category": category_value,
                "source_icon": icon_text,
                "source_lookup_basename": lookup,
                "source_archive": selection["selected"].get("archive"),
                "source_archive_path": selection["selected"].get("archive_path"),
                "source_virtual_path": selection["selected"].get("virtual_path"),
                "source_offset": int(selection["selected"]["offset"]),
                "source_size": int(selection["selected"]["size"]),
                "source_sha256": sha,
                "source_archive_selection": selection["archive_selection"],
                "source_archive_selection_evidence": selection["archive_selection_evidence"],
                "source_matches": [
                    {"archive": m.get("archive"), "archive_path": m.get("archive_path"),
                     "virtual_path": m.get("virtual_path"), "offset": int(m["offset"]),
                     "size": int(m["size"])}
                    for m in selection["source_matches"]],
                "target_icon_token": token,
                "token_rule": token_rule,
                "target_request_basename": target_filename,
                "target_pack_path": f"assets/textures/{target_filename}",
                "install_rel_path": f"Data\\z_aio\\{pack_id}\\{target_filename}",
                "icon_window_offset": "+0x07",
                "icon_window_length": ICON_WINDOW_BYTES,
                "icon_window_hex": window_hex,
                "raw_hex_before": raw_hex,
                "raw_hex_after": patched_raw.hex(),
                "changed_bytes": [ICON_OFFSET, TRAILING_OFFSET],
                "bmp": bmp,
                "host_same_basename_observation": host_observation,
            }
            row_out = {
                "ordinal": row.get("ordinal"),
                "source_category": category_value,
                "host_name_index": row.get("host_name_index"),
                "icon_binding": binding,
            }
            rows_out.append(row_out)
            patched_row = patched_document["rows"][row_index]
            patched_row["source_icon"] = icon_text
            patched_row["icon"] = token
            patched_row["raw_hex"] = patched_raw.hex()
            patched_row["icon_binding"] = binding
            if not any(a["target_filename"] == target_filename for a in assets):
                assets.append({
                    "kind": "counter_icon",
                    "source_title": source_title,
                    "source_icon": icon_text,
                    "source_lookup_basename": lookup,
                    "target_filename": target_filename,
                    "target_request_basename": target_filename,
                    "target_pack_path": f"assets/textures/{target_filename}",
                    "install_rel_path": f"Data\\z_aio\\{pack_id}\\{target_filename}",
                    "source_archive_path": selection["selected"].get("archive_path"),
                    "source_virtual_path": selection["selected"].get("virtual_path"),
                    "source_offset": int(selection["selected"]["offset"]),
                    "source_size": int(selection["selected"]["size"]),
                    "size_bytes": int(selection["selected"]["size"]),
                    "sha256": sha,
                    "status": "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED",
                    "runtime_compatibility": "UNKNOWN_NOT_TESTED",
                })
        except Blocked as exc:
            blocked_out.append({
                "source_category": category_value,
                "source_icon": icon_text,
                "source_lookup_basename": lookup,
                "status": exc.status,
                "detail": exc.detail,
            })

    if blocked_out:
        raise Blocked("DEMANDED_ICONS_BLOCKED", json.dumps(blocked_out, ensure_ascii=False))

    catalog = {
        "schema": CATALOG_SCHEMA,
        "source_title": source_title,
        "target_title": "CMSF2",
        "runtime_ready": False,
        "native_consumer": {
            "program": "CM Shock Force 2.exe",
            "display_function": "FUN_007311E0",
            "request_assembly": (
                "the display block builds \"special equipment \" (18 bytes) plus the "
                "counter row's +0x07 NUL-terminated text; FUN_00607C60 appends \".bmp\" "
                "(literal at 0x00BA61FC, length 4) and opens the name through the engine "
                "asset resolver FUN_0068D8D0 (offset 0 = loose file, otherwise BRZ entry)"),
            "icon_window": {
                "offset": "+0x07",
                "length": ICON_WINDOW_BYTES,
                "trailing_dword_offset": "+0x20",
                "max_token_bytes": MAX_TOKEN_BYTES,
            },
            "request_evidence": (
                "analysis/porting_wave31_ammo_counter_native.json (counter UI view), "
                "analysis/porting_wave29_asset_host_path.json (FUN_00607C60 name-only "
                "request and .bmp append), T1-D asset resolve point for FUN_0068D8D0"),
            "not_proven": (
                "the host archive index construction and the actual drawn pixels were not "
                "executed in this run"),
        },
        "namespace": {
            "asset_prefix": _title_prefix(source_title),
            "request_prefix": NATIVE_REQUEST_PREFIX,
            "extension": NATIVE_EXTENSION,
            "pack_id": pack_id,
            "token_rule": (
                "<aio_<title>_> + source icon text with whitespace removed; if that cannot "
                "fit the 25-byte window the key is the prefix + the first 12 hex digits of "
                "sha256(source_title + NUL + native lookup basename).  The rule never "
                "truncates a name and every derived token is uniqueness-checked."),
            "name_identity": (
                "the row keeps host_name_index and all control bytes; only +0x07..+0x1F "
                "carries the namespaced request stem"),
        },
        "source_archives": indexed,
        "host_archives": host_indexed,
        "demanded_lookup_basenames": sorted(
            {binding["source_lookup_basename"] for binding in
             (row["icon_binding"] for row in rows_out)}),
        "source_icon_inventory": _source_icon_inventory(
            entries, toc_cache, set(seen_lookups)),
        "documents": [{
            "input": str(document_path),
            "source_title": source_title,
            "row_count": len(document["rows"]),
        }],
        "rows": rows_out,
        "assets": assets,
        "pack_asset_index": [{
            "kind": "counter_icon",
            "source_materialized_path": _repo_relative(
                final_textures_dir / a["target_filename"]),
            "target_pack_path": a["target_pack_path"],
            "size_bytes": a["size_bytes"],
            "sha256": a["sha256"],
            "also_required_as": [],
            "source_title": a["source_title"],
            "source_icon": a["source_icon"],
            "install_rel_path": a["install_rel_path"],
        } for a in assets],
        "pack_integration": {
            "data_document": "ammo_private_counter_categories.json",
            "assets_subdir": "assets/textures",
            "archive": {
                "name": "z_aio_cmbs_counter_textures.brz",
                "pack_path": "assets/archives/z_aio_cmbs_counter_textures.brz",
                "install_rel_path": "Data/z_aio_cmbs_counter_textures.brz",
                "builder": "brz_tool.create_brz(textures_dir, archive_path)",
                "entry_names": [a["target_filename"] for a in assets],
            },
            "requirements": [
                "the patched document must replace data/ammo_private_counter_categories.json",
                "every texture must be staged under assets/textures with its exact filename",
                "the archive entry names must equal the native request basenames",
                "assets/asset_manifest.json and mappings/assets.json must list the "
                "install_rel_path",
            ],
            "note": (
                "public pack wiring is owned by RuntimeIntegrateClose; this catalog only "
                "produces the real files, names and provenance"),
        },
        "summary": {
            "rows": len(rows_out),
            "assets": len(assets),
            "blocked": 0,
            "source_archives_indexed": len(indexed),
            "host_archives_indexed": len(host_indexed),
        },
    }

    patched_document["icon_asset_batch"] = {
        "schema": CATALOG_SCHEMA,
        "catalog": "counter_icons.json",
        "assets": [a["target_filename"] for a in assets],
        "archive": "z_aio_cmbs_counter_textures.brz",
        "runtime_ready": False,
        "note": ("the icon fields in this document were rewritten from the source "
                 "archive pixels by materialize_cmbs_counter_icons.py; every other "
                 "row byte and field is unchanged"),
    }
    return catalog, patched_document


def _build_and_verify_archive(textures_dir: Path, archive_path: Path,
                              assets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build the real BRZ and re-parse it against the produced request names."""
    entry_count, toc_size, archive_size = create_brz(
        str(textures_dir), str(archive_path))
    archive = {
        "path": _repo_relative(archive_path),
        "name": archive_path.name,
        "entry_count": entry_count,
        "toc_size": toc_size,
        "size_bytes": archive_size,
        "sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest(),
        "install_rel_path": f"Data/{archive_path.name}",
    }
    with archive_path.open("rb") as stream:
        version, count, parsed_toc, parsed_entries = parse_brz_toc(stream)
    names = sorted(entry["name"] for entry in parsed_entries)
    expected = sorted(a["target_filename"] for a in assets)
    if names != expected:
        raise Blocked(
            "ARCHIVE_ENTRY_MISMATCH",
            f"archive entries {names} differ from produced request basenames {expected}")
    by_name = {a["target_filename"]: a for a in assets}
    for entry in parsed_entries:
        with archive_path.open("rb") as stream:
            stream.seek(entry["offset"])
            payload = stream.read(entry["size"])
        digest = hashlib.sha256(payload).hexdigest()
        if digest != by_name[entry["name"]]["sha256"]:
            raise Blocked(
                "ARCHIVE_PAYLOAD_MISMATCH",
                f"{entry['name']} payload sha256 {digest} != "
                f"{by_name[entry['name']]['sha256']}")
    archive["verified_by"] = (
        "brz_tool.parse_brz_toc reparse: entry names equal the native request "
        "basenames and every payload sha256 equals the source archive entry")
    archive["format_version"] = version
    archive["parsed_entry_count"] = count
    archive["parsed_toc_size"] = parsed_toc
    return archive


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Materialize the source-title icons demanded by converted "
                    "counter-category rows and patch their 25-byte icon windows.")
    parser.add_argument("--counter-document", type=Path, action="append", required=True,
                        help="produced aio.ammo-private-counter-categories.v1 document; "
                             "repeat for several pack-local documents")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="batch output root (assets/textures, counter_icons.json, "
                             "patched/ documents)")
    parser.add_argument("--source-manifest", type=Path, action="append", default=None,
                        help="TITLE=path to a source resource manifest; defaults to "
                             "aio/db/derived/resource_manifests/<title>_to_cmsf2.json")
    parser.add_argument("--host-manifest", type=Path, default=None,
                        help="optional CMSF2 resource manifest; only used to record "
                             "whether the same basename exists with different pixels")
    parser.add_argument("--patched-document", type=Path, default=None,
                        help="output path for the patched counter document (single input)")
    parser.add_argument("--pack-id", default="aio_cmbs_runtime",
                        help="pack id used in the loose-file install_rel_path")
    parser.add_argument("--write-archive", type=Path, default=None,
                        help="also build and re-verify a BRZ archive from the textures")
    args = parser.parse_args(argv)

    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    manifests: Dict[str, Path] = {}
    for raw in args.source_manifest or []:
        text = str(raw)
        if "=" not in text:
            parser.error(f"--source-manifest must be TITLE=PATH, got {text!r}")
        title, path = text.split("=", 1)
        manifests[title.strip().casefold()] = Path(path).resolve()

    host_manifest = args.host_manifest
    if host_manifest is None:
        candidate = DEFAULT_MANIFEST_DIR / "cmsf2_to_cmsf2.json"
        host_manifest = candidate if candidate.is_file() else None
    else:
        host_manifest = Path(host_manifest).resolve()

    documents = [Path(p).resolve() for p in args.counter_document]
    if args.patched_document is not None and len(documents) != 1:
        parser.error("--patched-document requires exactly one --counter-document")

    documents_out: List[Dict[str, Any]] = []
    combined_rows: List[Dict[str, Any]] = []
    combined_assets: List[Dict[str, Any]] = []
    catalogs: List[Dict[str, Any]] = []
    failures: List[Dict[str, Any]] = []
    seen_assets: Dict[str, str] = {}

    # Every document writes into one staging directory.  The canonical
    # assets/textures only ever holds a fully resolved batch, so a blocked run
    # can never leave a partial icon set behind.
    staging_dir = output_dir / "assets" / ".textures-staging"
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)

    for index, document_path in enumerate(documents):
        patched_path = (Path(args.patched_document).resolve()
                        if args.patched_document is not None else
                        output_dir / "patched" / "ammo_private_counter_categories.json")
        if len(documents) > 1 and args.patched_document is None:
            patched_path = (output_dir / "patched" / f"{index:02d}_"
                            + document_path.name)
        try:
            catalog, patched_document = materialize(
                document_path,
                source_manifests=manifests,
                host_manifest=host_manifest,
                output_dir=output_dir,
                textures_dir=staging_dir,
                pack_id=args.pack_id,
            )
        except Blocked as exc:
            failures.append({
                "document": str(document_path),
                "status": exc.status,
                "detail": exc.detail,
            })
            continue
        write_json(patched_path, patched_document)
        documents_out.append({
            "input": str(document_path),
            "patched": str(patched_path),
            "source_title": catalog["source_title"],
            "rows": len(catalog["rows"]),
            "assets": len(catalog["assets"]),
        })
        document_catalog_path = (output_dir / "documents"
                                 / f"{index:02d}_{document_path.stem}_counter_icons.json")
        catalog["document_catalog_path"] = str(document_catalog_path)
        write_json(document_catalog_path, catalog)
        catalogs.append(catalog)
        combined_rows.extend(catalog["rows"])
        for asset in catalog["assets"]:
            previous = seen_assets.get(asset["target_filename"])
            if previous is not None and previous != asset["sha256"]:
                failures.append({
                    "document": str(document_path),
                    "status": "TARGET_ASSET_BYTES_CONFLICT",
                    "detail": f"{asset['target_filename']} is produced with different bytes",
                })
            seen_assets[asset["target_filename"]] = asset["sha256"]
            if not any(a["target_filename"] == asset["target_filename"]
                       for a in combined_assets):
                combined_assets.append(asset)

    if failures:
        report = {
            "schema": CATALOG_SCHEMA,
            "ok": False,
            "runtime_ready": False,
            "documents": documents_out,
            "failures": failures,
            "summary": {"documents": len(documents), "failed_documents": len(failures),
                        "rows": len(combined_rows), "assets": len(combined_assets)},
        }
        write_json(output_dir / "counter_icons.json", report)
        print(f"BLOCKED|documents={len(documents)} failures={len(failures)}")
        for failure in failures:
            print(f"FAIL|{failure.get('status')}|{failure.get('document')}|"
                  f"{failure.get('detail')}")
        return 1

    # Only a fully resolved batch reaches the canonical texture directory.
    final_textures_dir = output_dir / "assets" / "textures"
    previous_dir = output_dir / "assets" / ".textures-previous"
    if previous_dir.exists():
        shutil.rmtree(previous_dir)
    if final_textures_dir.exists():
        final_textures_dir.rename(previous_dir)
    staging_dir.rename(final_textures_dir)
    if previous_dir.exists():
        shutil.rmtree(previous_dir)

    archive = None
    if args.write_archive is not None:
        archive = _build_and_verify_archive(
            final_textures_dir, Path(args.write_archive).resolve(), combined_assets)

    if len(catalogs) == 1:
        combined = catalogs[0]
        combined["ok"] = True
        combined["documents"] = documents_out
        combined["summary"]["documents"] = len(documents)
        if archive is not None:
            combined["archive"] = archive
    else:
        combined = {
            "schema": CATALOG_SCHEMA,
            "ok": True,
            "runtime_ready": False,
            "source_title": ", ".join(sorted({c["source_title"] for c in catalogs})),
            "target_title": "CMSF2",
            "native_consumer": catalogs[0]["native_consumer"],
            "namespace": catalogs[0]["namespace"],
            "source_archives": [a for c in catalogs for a in c["source_archives"]],
            "host_archives": catalogs[0].get("host_archives") or [],
            "documents": documents_out,
            "document_catalogs": [c["document_catalog_path"] for c in catalogs],
            "rows": combined_rows,
            "assets": combined_assets,
            "archives": [archive] if archive is not None else [],
            "pack_asset_index": [{
                "kind": "counter_icon",
                "source_materialized_path": _repo_relative(
                    output_dir / "assets" / "textures" / a["target_filename"]),
                "target_pack_path": a["target_pack_path"],
                "size_bytes": a["size_bytes"],
                "sha256": a["sha256"],
                "also_required_as": [],
                "source_title": a["source_title"],
                "source_icon": a["source_icon"],
                "install_rel_path": a["install_rel_path"],
            } for a in combined_assets],
            "pack_integration": catalogs[0]["pack_integration"],
            "summary": {
                "documents": len(documents),
                "rows": len(combined_rows),
                "assets": len(combined_assets),
            },
        }
    write_json(output_dir / "counter_icons.json", combined)
    print(f"OK|documents={len(documents)} rows={len(combined_rows)} "
          f"assets={len(combined_assets)}")
    for asset in combined_assets:
        print(f"ASSET|{asset['target_filename']}|{asset['size_bytes']}|{asset['sha256']}|"
              f"{asset['source_archive_path']}|{asset['source_virtual_path']}")
    for row in combined_rows:
        binding = row["icon_binding"]
        print(f"ROW|{binding['source_category']}|{binding['source_icon']}|"
              f"{binding['target_icon_token']}|{binding['target_request_basename']}|"
              f"{binding['icon_window_hex']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
