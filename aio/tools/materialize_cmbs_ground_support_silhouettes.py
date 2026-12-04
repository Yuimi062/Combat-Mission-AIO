#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Materialize the ground-support (type_tag 9) silhouette bitmaps a produced row demands.

The right-hand detail panel of the "AVAILABLE ARTILLERY" list builds its image
request in ``sub_6E59A0`` (0x006E59A0):

    0x006E59CC  IMUL EDX, dword ptr [ESI + 0x100], 0xB0   ; payload row index
    0x006E59EF  ADD  EDX, 0xB7809C                        ; payload row + 0x5C
    0x006E5A0E  CALL 0x00451570                           ; copy into std::string
    0x006E5A22  CALL dword ptr [EAX + 0x18]               ; zero-arg getter
    0x006E5A26  CALL 0x007BBEA0                           ; "silhouette " + token

``FUN_007BBEA0`` prefixes the 11-byte literal ``silhouette `` (0x00BABAF8) and
``FUN_00607C60`` appends ``.bmp`` (0x00BA61FC); the result resolves through
``FUN_0068D8D0`` (archive index first, loose file second).  The request string
carries no directory and no namespace, so the pack entry name must be exactly
that basename.

The panel is the ``Artillery`` object (secondary vtable ``??_7Artillery@@6B@_0``,
xref 0x00BA9474, constructed by ``FUN_006E4D50`` from ``sub_7265D0`` @0x00727049);
its payload table is the host type_tag 9 payload table at ``0x00B78040``
(stride 0xB0, 25 rows).  The token operand ``0x006E59EF ADD EDX,0xB7809C`` is
already a registered rebase site in ``support_sites.generated.h`` with
``physical_delta 0x5C``, so an appended union row carries its own token and this
stage only has to ship the bitmap.

The 20-byte token at row ``+0x5C`` is only the *source* key used to select the
bitmap; the row's rarity block (``+0x70..+0xA3``) and 12-byte tail
(``+0xA4..+0xAF``) are carried untouched in the shipped ``row_hex``.  The asset
the pack ships is addressed by the private short key ``aio_cmbs_s%08x`` derived
from the row's ``source_payload_id`` (18 ASCII bytes + NUL fits the same 20-byte
window), so each payload row gets a distinct resource even when several rows
reuse one source token.

A row is served only from the source archive under the exact basename built from
its original token.  A demanded row whose entry cannot be selected, read or
header-verified blocks the run: no host bitmap is ever substituted, and no name
is ever guessed from a near-miss.

Inputs are the produced document's own ``payload_rows[].row_hex`` (never a copied
constant) and the source resource manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

TOOLS_DIR = Path(__file__).resolve().parent
AIO_ROOT = TOOLS_DIR.parent
sys.path.insert(0, str(TOOLS_DIR))

from materialize_cmbs_counter_icons import (  # noqa: E402
    Blocked,
    _archive_index,
    _bmp_summary,
    _select_exact,
    load_json,
    write_json,
)
from materialize_cmbs_bmp2m_slice import exact_entry_bytes  # noqa: E402
from brz_tool import create_brz_from_files, parse_brz_toc  # noqa: E402

DOCUMENT_SCHEMA = "aio.cmx2.support-union-rows.v2"
# v1 predates the per-row source_mortar_profile_id; this stage only reads payload
# tokens and identities, both unchanged by that field, so both versions load.
DOCUMENT_SCHEMAS = (DOCUMENT_SCHEMA, "aio.cmx2.support-union-rows.v1")
# The upstream tag-9 document (convert_cmbs_personnel_groups.py:699) is a
# different shape: its payload rows live under payload_table.appended_rows and
# carry union_row.  It is ``build_support_union_document``'s INPUT, not its
# output, so it is never what this stage reads.  Only the SHIPPED document is
# consumed here; the upstream shape is rejected rather than coerced.
UPSTREAM_DOCUMENT_SCHEMA = "aio.cmx2.tag9-support-union-rows.v1"
CATALOG_SCHEMA = "aio.cmbs.ground-support-silhouettes.v2"

# Own archive, so the produced basenames never collide with the air-support
# silhouette archive or with the vehicle texture archive.
ARCHIVE_NAME = "z_aio_cmbs_ground_support_textures.brz"

NATIVE_REQUEST_PREFIX = "silhouette "
NATIVE_EXTENSION = ".bmp"

PAYLOAD_STRIDE = 0xB0
PAYLOAD_WINDOW_BYTES = 0x188
TOKEN_OFFSET = 0x5C
# The private token occupies row +0x5C..+0x6F only (20 bytes).  +0x70..+0xA3 is
# the row's rarity block and +0xA4..+0xAF its 12-byte tail; both stay in the
# shipped row_hex byte-for-byte and are never read or rewritten here.
TOKEN_WINDOW_BYTES = 0x14
# Every private CMBS support silhouette asset is addressed by the short key
# ``aio_cmbs_s%08x``: lower-case 8-digit hex of the row's source_payload_id,
# 18 ASCII bytes + NUL = 19 <= the 20-byte token window.  pid 7 ->
# "aio_cmbs_s00000007".  The runtime writer that stamps the row must match this
# exact spelling; the producer derives it from the same source_payload_id.
SHORT_TOKEN_TEMPLATE = "aio_cmbs_s%08x"
SHORT_TOKEN_ASCII_BYTES = 18

# The token operand the native detail panel adds its row offset to.  Recorded so
# a reader can see which captured site makes "+0x5C inside the row" true.
TOKEN_OPERAND_SITE = "0x006E59EF ADD EDX,0xB7809C (support_sites.generated.h delta 0x5C)"


def _row_token(row_hex: str, payload_id: int) -> str:
    """Read the NUL-terminated source token from the 20-byte window at +0x5C."""
    try:
        payload = bytes.fromhex(row_hex)
    except ValueError as exc:
        raise Blocked("SOURCE_PAYLOAD_ROW_INVALID",
                      f"payload row {payload_id} is not hex: {exc}") from None
    if len(payload) < PAYLOAD_STRIDE:
        raise Blocked("SOURCE_PAYLOAD_ROW_INVALID",
                      f"payload row {payload_id} is {len(payload)} bytes; a type_tag 9 "
                      f"payload row is {PAYLOAD_STRIDE} bytes")
    window = payload[TOKEN_OFFSET:TOKEN_OFFSET + TOKEN_WINDOW_BYTES]
    terminator = window.find(b"\0")
    if terminator < 0:
        raise Blocked("SOURCE_PAYLOAD_TOKEN_UNTERMINATED",
                      f"payload row {payload_id} has no NUL terminator in the "
                      f"{TOKEN_WINDOW_BYTES}-byte token window at 0x{TOKEN_OFFSET:X}")
    raw = window[:terminator]
    if not raw:
        raise Blocked("SOURCE_PAYLOAD_TOKEN_EMPTY",
                      f"payload row {payload_id} carries no token at 0x{TOKEN_OFFSET:X}")
    try:
        token = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Blocked("SOURCE_PAYLOAD_TOKEN_NOT_ASCII",
                      f"payload row {payload_id} token is not ASCII: {exc}") from None
    if "/" in token or "\\" in token:
        raise Blocked("SOURCE_PAYLOAD_TOKEN_HAS_PATH",
                      f"payload row {payload_id} token {token!r} contains a path separator; "
                      "the native request appends it verbatim")
    return token


def _short_token(payload_id: int) -> str:
    """Derive the short native request key for one ``source_payload_id``."""
    if type(payload_id) is not int or not (0 < payload_id <= 0xFFFFFFFF):
        raise Blocked("SOURCE_PAYLOAD_ROW_INVALID",
                      f"source_payload_id {payload_id!r} is not a positive 32-bit integer")
    token = SHORT_TOKEN_TEMPLATE % payload_id
    if len(token.encode("ascii")) != SHORT_TOKEN_ASCII_BYTES:
        raise Blocked("SHORT_TOKEN_LENGTH_INVALID",
                      f"short token {token!r} is not {SHORT_TOKEN_ASCII_BYTES} ASCII bytes")
    return token


def _payload_rows(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every shipped payload row with its source token and short request key.

    One row yields one asset even when several rows share a source token: the
    runtime stamps a distinct short key per ``source_payload_id``.  Deriving one
    asset per row (never per token, never per union row) is what keeps two rows
    that reuse ``2s19`` from collapsing into one resource.
    """
    rows = document.get("payload_rows")
    if not isinstance(rows, list):
        raise Blocked("SOURCE_DOCUMENT_INVALID", "document has no payload_rows list")
    parsed: List[Dict[str, Any]] = []
    seen: Dict[str, int] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise Blocked("SOURCE_PAYLOAD_ROW_INVALID", "payload_rows entry is not an object")
        payload_id = row.get("source_payload_id")
        row_hex = row.get("row_hex")
        if type(payload_id) is not int or payload_id <= 0 or not isinstance(row_hex, str):
            raise Blocked(
                "SOURCE_PAYLOAD_ROW_INVALID",
                f"payload row {payload_id!r} has no positive source_payload_id/row_hex pair")
        short_token = _short_token(payload_id)
        if short_token in seen:
            raise Blocked(
                "SOURCE_PAYLOAD_ID_DUPLICATE",
                f"source_payload_id {payload_id} repeats; its short key {short_token!r} "
                "would publish twice")
        seen[short_token] = payload_id
        parsed.append({
            "source_payload_id": payload_id,
            "source_token": _row_token(row_hex, payload_id),
            "short_token": short_token,
        })
    return parsed


def _token_index(document: Dict[str, Any]) -> Dict[str, List[int]]:
    """Map every short request key to its ``source_payload_id``."""
    index: Dict[str, List[int]] = {}
    for row in _payload_rows(document):
        index.setdefault(row["short_token"], []).append(row["source_payload_id"])
    return index


def token_index(document_path: Path) -> Dict[str, List[int]]:
    """Public: map every declared short request key to its source payload id."""
    document = load_json(Path(document_path))
    if not isinstance(document, dict):
        raise Blocked("SOURCE_DOCUMENT_INVALID", f"{document_path} is not a JSON object")
    schema = document.get("schema")
    if schema == UPSTREAM_DOCUMENT_SCHEMA:
        raise Blocked(
            "SOURCE_DOCUMENT_IS_UPSTREAM_SHAPE",
            f"{document_path} is the upstream tag-9 document ({UPSTREAM_DOCUMENT_SCHEMA}), which is build_support_union_document's INPUT; this stage reads the shipped "
            f"document ({DOCUMENT_SCHEMA}) and must not coerce one shape into the other")
    if schema not in DOCUMENT_SCHEMAS:
        raise Blocked("SOURCE_DOCUMENT_INVALID",
                      f"{document_path} declares schema {schema!r}, not "
                      f"{' or '.join(DOCUMENT_SCHEMAS)}")
    return _token_index(document)


def materialize(document_path: Path,
                source_manifest_path: Path,
                output_dir: Path,
                demanded: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Produce the demanded ground-support silhouette bitmaps and their catalog.

    ``demanded=None`` serves every token the document declares.  An explicit
    sequence narrows the run to those tokens; any token the document does not
    declare is reported in ``tokens_absent_from_document`` and blocks nothing on
    its own -- but a *declared* token that the source archive cannot serve always
    blocks the run.
    """
    document_path = Path(document_path)
    source_manifest_path = Path(source_manifest_path)
    document = load_json(document_path)
    if not isinstance(document, dict):
        raise Blocked("SOURCE_DOCUMENT_INVALID", f"{document_path} is not a JSON object")
    schema = document.get("schema")
    if schema == UPSTREAM_DOCUMENT_SCHEMA:
        raise Blocked(
            "SOURCE_DOCUMENT_IS_UPSTREAM_SHAPE",
            f"{document_path} is the upstream tag-9 document ({UPSTREAM_DOCUMENT_SCHEMA}), the INPUT of build_support_union_document; this stage reads the shipped "
            f"document ({DOCUMENT_SCHEMA})")
    if schema not in DOCUMENT_SCHEMAS:
        raise Blocked("SOURCE_DOCUMENT_INVALID",
                      f"{document_path} declares schema {schema!r}, not "
                      f"{' or '.join(DOCUMENT_SCHEMAS)}")

    rows = _payload_rows(document)
    if demanded is None:
        selected = rows
        absent: List[str] = []
    else:
        wanted = {str(item) for item in demanded}
        selected = [row for row in rows
                    if row["short_token"] in wanted
                    or row["source_token"] in wanted
                    or str(row["source_payload_id"]) in wanted]
        declared = ({row["short_token"] for row in rows}
                    | {row["source_token"] for row in rows}
                    | {str(row["source_payload_id"]) for row in rows})
        absent = sorted(wanted - declared)

    source_manifest = load_json(source_manifest_path)
    if not isinstance(source_manifest, dict):
        raise Blocked("SOURCE_MANIFEST_INVALID",
                      f"{source_manifest_path} is not a JSON object")
    entries, toc_cache, _indexed = _archive_index(source_manifest)
    assets: List[Dict[str, Any]] = []

    for row in selected:
        # The source bitmap is found by the row's original token; the shipped
        # entry name is the short key the runtime stamps into the same window.
        lookup = f"{NATIVE_REQUEST_PREFIX}{row['source_token']}{NATIVE_EXTENSION}"
        target_name = f"{NATIVE_REQUEST_PREFIX}{row['short_token']}{NATIVE_EXTENSION}"
        selection = _select_exact(entries, lookup)
        payload = exact_entry_bytes(selection["selected"], toc_cache)
        summary = _bmp_summary(payload, target_name)
        digest = hashlib.sha256(payload).hexdigest()
        target = Path(output_dir) / "textures" / target_name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        assets.append({
            "filename": target_name,
            "target_filename": target_name,
            "request_token": row["short_token"],
            "source_token": row["source_token"],
            "source_payload_id": row["source_payload_id"],
            "source_payload_ids": [row["source_payload_id"]],
            "type": "ground_support_silhouette",
            "status": "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED",
            "size_bytes": len(payload),
            "sha256": digest,
            "bmp": summary,
            "source_archive_path": selection["selected"].get("archive_path"),
            "source_virtual_path": selection["selected"].get("virtual_path"),
            "source_offset": selection["selected"].get("offset"),
            "source_size": selection["selected"].get("size"),
            "source_matches": len(selection["source_matches"]),
            "archive_selection": selection.get("archive_selection"),
        })

    catalog = {
        "schema": CATALOG_SCHEMA,
        "source_title": document.get("source_title"),
        "document": document_path.name,
        "native_request_prefix": NATIVE_REQUEST_PREFIX,
        "native_extension": NATIVE_EXTENSION,
        "request_site": "0x006E5A26 CALL 0x007BBEA0 inside sub_6E59A0",
        "shipped_document": document_path.name,
        "token_operand_site": TOKEN_OPERAND_SITE,
        "short_token_template": SHORT_TOKEN_TEMPLATE,
        "token_window": {
            "offset_hex": "0x5C",
            "bytes": TOKEN_WINDOW_BYTES,
            "rarity_preserved": "0x70..0xA3",
            "tail_preserved": "0xA4..0xAF",
        },
        "panel": {
            "secondary_vtable": "??_7Artillery@@6B@_0 (xref 0x00BA9474)",
            "constructor": "FUN_006E4D50 @0x00727049",
            "payload_table": "0x00B78040 stride 0xB0, 25 rows",
        },
        "payload_row_count": len(rows),
        "demanded_tokens": [row["short_token"] for row in selected],
        "tokens_absent_from_document": absent,
        "assets": assets,
        "note": (
            "each entry name is the exact basename the native consumer assembles from the short "
            "key aio_cmbs_s%08x; the source bitmap is selected by the row's original token. The "
            "row_hex ships unchanged, so the +0x70..0xA3 rarity and +0xA4..0xAF tail are never "
            "touched here. The pack declares the archive as its only route (no loose copy). "
            "Static/offline materialization: it proves the archive carries source-identical "
            "bytes, never that the panel renders"),
    }
    write_json(Path(output_dir) / "ground_support_silhouettes_catalog.json", catalog)
    return catalog


def build_archive(assets_dir: Path, assets: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Pack the produced bitmaps into their own BRZ and re-parse it.

    Mirrors the air-support producer's contract: the archive is written, then
    re-parsed from disk so entry names, offsets and payload sha256 are taken from
    the real TOC rather than from the writer's return value.
    """
    assets_dir = Path(assets_dir)
    archive_path = assets_dir / "archives" / ARCHIVE_NAME
    files = []
    for asset in assets:
        path = assets_dir / "textures" / asset["target_filename"]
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
        raise Blocked(
            "PRODUCED_ARCHIVE_REPARSE_MISMATCH",
            f"{ARCHIVE_NAME} writer reported {entry_count} entries / toc {toc_size}, but the "
            f"on-disk TOC reads {count} entries / toc {disk_toc_size}")
    by_key: Dict[str, Dict[str, Any]] = {}
    with archive_path.open("rb") as stream:
        for entry in disk_entries:
            if entry["dir"]:
                raise Blocked(
                    "PRODUCED_ARCHIVE_ENTRY_HAS_DIRECTORY",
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
                raise Blocked(
                    "PRODUCED_ARCHIVE_SHORT_READ",
                    f"{ARCHIVE_NAME} entry {entry['name']!r} yields {len(payload)} of "
                    f"{entry['size']} bytes")
            by_key[key] = {
                "name": entry["name"],
                "size": entry["size"],
                "offset": entry["offset"],
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
    if len(by_key) != count:
        raise Blocked(
            "PRODUCED_ARCHIVE_REPARSE_MISMATCH",
            f"{ARCHIVE_NAME} on-disk TOC lists {count} entries but {len(by_key)} distinct "
            "basenames were read")
    entries = list(by_key.values())
    for asset in assets:
        entry = by_key.get(asset["target_filename"].casefold())
        if entry is None:
            raise Blocked("PRODUCED_ARCHIVE_ENTRY_MISSING",
                          f"{ARCHIVE_NAME} carries no entry {asset['target_filename']!r}")
        if entry["sha256"] != asset["sha256"]:
            raise Blocked(
                "PRODUCED_ARCHIVE_PAYLOAD_MISMATCH",
                f"{ARCHIVE_NAME} entry {entry['name']!r} carries {entry['sha256']}, "
                f"not the source bytes {asset['sha256']}")
    return {
        "archive": {
            "pack_path": f"assets/archives/{ARCHIVE_NAME}",
            "install_rel_path": f"Data/{ARCHIVE_NAME}",
            "format_version": 0,
            "entry_count": entry_count,
            "toc_size": toc_size,
            "size_bytes": archive_path.stat().st_size,
        },
        "entries": entries,
        "archive_path": str(archive_path),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Materialize the CMBS ground-support (type_tag 9) silhouette bitmaps a "
                    "produced payload row demands.")
    parser.add_argument("--document", required=True,
                        help="shipped support_union_rows.json (aio.cmx2.support-union-rows.v2/v1) from the pack work/Data directory")
    parser.add_argument("--source-manifest", required=True,
                        help="source resource manifest (cmbs_to_cmsf2.json)")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--token", action="append", default=None,
                        help="serve only these rows (repeatable): a short key aio_cmbs_s%08x, "
                             "an original source token, or a source_payload_id; default serves "
                             "every payload row the document declares")
    # Archive packing is a distinct step, so a materialization run and an archive
    # build are separately observable.  pack_builder imports build_archive()
    # directly; this flag exists for the same work outside a pack build.
    parser.add_argument("--build-archive", action="store_true",
                        help="after materializing, pack the assets into their own "
                             f"{ARCHIVE_NAME} and verify the on-disk TOC")
    args = parser.parse_args(argv)

    try:
        catalog = materialize(Path(args.document), Path(args.source_manifest),
                              Path(args.output_dir), args.token)
        built = build_archive(Path(args.output_dir), catalog["assets"]) \
            if args.build_archive else None
    except Blocked as exc:
        print(json.dumps({"blocked": exc.reason if hasattr(exc, "reason") else str(exc)},
                         ensure_ascii=False))
        return 2
    summary = {
        "assets": len(catalog["assets"]),
        "payload_rows": catalog["payload_row_count"],
        "tokens": len(catalog["demanded_tokens"]),
        "absent": catalog["tokens_absent_from_document"],
        "output": str(Path(args.output_dir) / "ground_support_silhouettes_catalog.json"),
    }
    if built is not None:
        summary["archive"] = built["archive"]
        summary["archive_entries"] = len(built["entries"])
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
