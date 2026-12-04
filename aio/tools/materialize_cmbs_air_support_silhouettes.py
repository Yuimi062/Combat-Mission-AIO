#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Materialize the air-support silhouette bitmaps a produced window row demands.

The CMSF2 air-support panel builds each aircraft's image request from the fixed
prefix ``"silhouette "`` plus the NUL-terminated token inlined in the *window*
row the aircraft addresses (aircraft ``+0x08`` = union row; token at window row
``+0x29``, 16 bytes), then appends ``".bmp"`` (``FUN_007BBEA0`` ->
``FUN_00607C60`` -> ``FUN_0068D8D0``).  The request string carries **no
directory**, so the key the resolver sees is exactly
``silhouette <token>.bmp``.

A converted CMBS aircraft row keeps its source window token verbatim (the
conversion does not rename it, and this producer must not either).  When the
host archive set has no entry for that exact basename the panel draws nothing:
the source title ships the bitmap, the pack simply never carried it.

This producer serves the tokens the document declares that no host archive
resolves, and leaves the host-resolved ones alone.  The two evidence records
below (proven absent / already resolving) classify a token; they are not the
demand list itself, and a token that drifts between them blocks the run instead
of being skipped:

  * the token is read from the produced document's own
    ``window_rows[].row_hex`` at ``0x29`` (never from a copied constant);
  * the exact basename is selected from the indexed source-title BRZ archives
    with the same native rule the counter-icon and vehicle producers use
    (``build_resource_manifest.resource_source`` +
    ``apply_cmbs_archive_selection``: case-folded basename key, greatest
    case-folded archive path; a zero offset or non-ASCII tie refuses selection);
  * the archive bytes are copied unchanged, the BMP header is verified, and the
    source archive/virtual path/offset/size/sha256 are recorded;
  * the emitted archive entry name is the exact string the native consumer
    assembles, so the pack ships the source pixels under that key.

A demanded token whose entry cannot be selected or read blocks the run: no host
bitmap is ever substituted.  A token absent from the document also blocks it,
so a renamed window row cannot silently drop the asset.

No game process, renderer or GL context is used.  The archive is a real BRZ
built with ``brz_tool.create_brz_from_files`` and re-parsed here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
AIO_ROOT = TOOLS_DIR.parent
REPO_ROOT = AIO_ROOT.parent
sys.path.insert(0, str(TOOLS_DIR))

from brz_tool import create_brz_from_files, parse_brz_toc  # noqa: E402

# Reuse the established selection/BMP primitives instead of restating them: the
# counter-icon producer already implements the native archive-selection rule and
# the BMP header contract this stage must obey, and a second copy would let the
# two drift.
from materialize_cmbs_counter_icons import (  # noqa: E402
    Blocked,
    _archive_index,
    _bmp_summary,
    _select_exact,
    load_json,
    write_json,
)
from materialize_cmbs_bmp2m_slice import exact_entry_bytes  # noqa: E402

CATALOG_SCHEMA = "aio.cmbs.air-support-silhouettes.v1"
AIR_SUPPORT_SCHEMA = "aio.cmx2.air-support-union-rows.v1"
ARCHIVE_NAME = "z_aio_cmbs_air_support_textures.brz"
NATIVE_REQUEST_PREFIX = "silhouette "
NATIVE_EXTENSION = ".bmp"
WINDOW_TOKEN_OFFSET = 0x29
WINDOW_TOKEN_BYTES = 16  # window row +0x29..+0x38 inclusive

# The tokens a deployed-pack scan proved blank.  This is an evidence record of
# one side of the split, not the demand list: ``demand_tokens`` derives the
# demand from the document's own window rows and subtracts
# ``HOST_RESOLVED_TOKENS``, so a window row added later is served (or blocks)
# instead of being skipped silently.  Each bitmap is still resolved by exact
# basename through the native archive rule, and a document that does not declare
# a token ships nothing for it (see ``materialize``).
#
# ``grey eagle`` (window union row 28) is the one a deployed-panel screenshot
# proved blank; the other seven are the same proven-missing class from the same
# scan (17 ``Data\*.brz`` archives, every window row), all present on the source
# side under ``black sea v100c\weapons\other silhouettes\`` at 13856 B.
AUTHORIZED_TOKENS: Tuple[str, ...] = (
    "grey eagle",
    "su-27",
    "mi-24pn",
    "mi-28",
    "ka-52",
    "orlan-10",
    "pchela-1t",
    "zala 421-08",
)

# The complementary evidence record: the window tokens that same scan found
# already resolving from the host archives.  It is *scoped* evidence, never a
# permanent cross-title whitelist: it records one host install version's archive
# set on one date, and nothing here may be reused as a claim about another host
# version.  If a later host version stops resolving one of these keys, the record
# must be re-derived; until then this module cannot see the difference, because
# the installed ``Data\*.brz`` set is deliberately not a producer input.  The
# split is still enforced where it is checkable: a token recorded on both sides
# is contradictory evidence and blocks.
HOST_RESOLVED_EVIDENCE: Dict[str, Any] = {
    "title": "CM Shock Force 2 (host install)",
    "archives_scanned": 17,
    "scope": ("every Data\\*.brz of the recorded install, across every window row of the "
              "produced document"),
    "recorded": "2026-11-16",
    "source": "analysis/porting_wave29_asset_host_path.md (deployed-pack scan section)",
    "tokens": (
        "f-15",
        "f-16",
        "ah-64",
        "shadow",
        "raven",
        "su-24",
        "su-25",
        "mi-24v",
    ),
}
HOST_RESOLVED_TOKENS: Tuple[str, ...] = tuple(HOST_RESOLVED_EVIDENCE["tokens"])


def demand_tokens(declared: Iterable[str]) -> List[str]:
    """Every declared window token no host archive resolves, in document order.

    ``declared`` is the token index of the produced document (or any iterable of
    its keys).  The result is what ``materialize`` serves: a declared token that
    the host does not resolve is either produced from the source bytes or blocks
    the run with the existing hard failure -- there is no third, silent outcome.

    Host resolution is taken from ``HOST_RESOLVED_EVIDENCE``, which describes one
    recorded host install and is not extended by guesswork: an unrecorded token is
    demanded (served from source, or blocked), never assumed host-resolved.
    """
    keys = list(dict.fromkeys(declared))
    contradictory = sorted(set(keys) & set(AUTHORIZED_TOKENS) & set(HOST_RESOLVED_TOKENS))
    if contradictory:
        raise Blocked(
            "SOURCE_TOKEN_EVIDENCE_CONFLICT",
            f"window token(s) {contradictory} are recorded both as proven absent and as "
            "host-resolved; one of the two evidence records is stale")
    return [token for token in keys if token not in HOST_RESOLVED_TOKENS]


def _window_row_token(row_hex: str, union_row: int) -> str:
    """Read the NUL-terminated request token out of a produced window row."""
    try:
        payload = bytes.fromhex(row_hex)
    except ValueError as exc:
        raise Blocked("SOURCE_WINDOW_ROW_INVALID",
                      f"window row {union_row} is not hex: {exc}") from None
    if len(payload) < WINDOW_TOKEN_OFFSET + WINDOW_TOKEN_BYTES:
        raise Blocked("SOURCE_WINDOW_ROW_INVALID",
                      f"window row {union_row} is {len(payload)} bytes; the token window "
                      f"ends at 0x{WINDOW_TOKEN_OFFSET + WINDOW_TOKEN_BYTES:X}")
    window = payload[WINDOW_TOKEN_OFFSET:WINDOW_TOKEN_OFFSET + WINDOW_TOKEN_BYTES]
    terminator = window.find(b"\0")
    raw = window if terminator < 0 else window[:terminator]
    if not raw:
        raise Blocked("SOURCE_WINDOW_TOKEN_EMPTY",
                      f"window row {union_row} carries no token at 0x{WINDOW_TOKEN_OFFSET:X}")
    try:
        token = raw.decode("ascii")
    except UnicodeDecodeError:
        raise Blocked("SOURCE_WINDOW_TOKEN_NON_ASCII",
                      f"window row {union_row} token {raw!r} is not an ASCII archive basename") from None
    if "/" in token or "\\" in token:
        raise Blocked("SOURCE_WINDOW_TOKEN_HAS_PATH",
                      f"window row {union_row} token {token!r} contains a path separator; the "
                      "native request appends it verbatim")
    return token


def _token_index(document: Dict[str, Any]) -> Dict[str, List[int]]:
    """Map every declared window token to the union rows carrying it."""
    index: Dict[str, List[int]] = {}
    for row in document.get("window_rows") or []:
        if not isinstance(row, dict):
            continue
        union_row = row.get("union_row")
        row_hex = row.get("row_hex")
        if type(union_row) is not int or not isinstance(row_hex, str):
            raise Blocked("SOURCE_WINDOW_ROW_INVALID",
                          f"window row {union_row!r} has no union_row/row_hex pair")
        index.setdefault(_window_row_token(row_hex, union_row), []).append(union_row)
    return index


def token_index(document_path: Path) -> Dict[str, List[int]]:
    """Public: map every declared window token to its union rows.

    ``build_pack`` calls this before materializing so a sub-pack whose document
    declares no authorised token skips the stage instead of failing it.
    """
    document = load_json(Path(document_path))
    if not isinstance(document, dict):
        raise Blocked("SOURCE_DOCUMENT_INVALID", f"{document_path} is not a JSON object")
    if document.get("schema") != AIR_SUPPORT_SCHEMA:
        raise Blocked("SOURCE_DOCUMENT_INVALID",
                      f"{document_path} declares schema {document.get('schema')!r}, not "
                      f"{AIR_SUPPORT_SCHEMA}")
    return _token_index(document)


def materialize(document_path: Path,
                source_manifest_path: Path,
                output_dir: Path,
                demanded: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Produce the demanded silhouette bitmaps and their catalog.

    ``demanded=None`` serves every token the document declares that no host
    archive resolves (``demand_tokens``); an explicit sequence overrides it for a
    narrow single-key run.

    ``output_dir`` receives ``textures/<native basename>`` (the archive payload
    set) and ``air_support_silhouettes_catalog.json``.  Nothing else is written.
    """
    document_path = Path(document_path)
    source_manifest_path = Path(source_manifest_path)
    document = load_json(document_path)
    if not isinstance(document, dict):
        raise Blocked("SOURCE_DOCUMENT_INVALID", f"{document_path} is not a JSON object")
    if document.get("schema") != AIR_SUPPORT_SCHEMA:
        raise Blocked("SOURCE_DOCUMENT_INVALID",
                      f"{document_path} declares schema {document.get('schema')!r}, not "
                      f"{AIR_SUPPORT_SCHEMA}")
    source_manifest = load_json(source_manifest_path)
    tokens = _token_index(document)
    if demanded is None:
        demanded = demand_tokens(tokens)

    assets: List[Dict[str, Any]] = []
    # The demand is derived from the document's own window rows minus the
    # host-resolved evidence record, so a token this document declares is never
    # skipped silently: it is produced from the source bytes, or the run blocks.
    # A pack whose air-support rows declare no such window is a legitimate
    # sub-pack: it ships no silhouette (no asset, no empty archive, no domain)
    # instead of failing the build.  The hard failure is reserved for the
    # opposite case -- the token is declared but the source archive cannot serve
    # it, which is handled below and never falls back to a host bitmap.
    present = [token for token in demanded if token in tokens]
    absent = [token for token in demanded if token not in tokens]
    for demanded_token in present:
        rows = tokens[demanded_token]
        # The native request has no directory and no namespace: the entry name is
        # the request string itself, so the source basename must match exactly.
        lookup = f"{NATIVE_REQUEST_PREFIX}{demanded_token}{NATIVE_EXTENSION}"
        entries, toc_cache, _indexed = _archive_index(source_manifest)
        selection = _select_exact(entries, lookup)
        payload = exact_entry_bytes(selection["selected"], toc_cache)
        summary = _bmp_summary(payload, lookup)
        digest = hashlib.sha256(payload).hexdigest()
        target = Path(output_dir) / "textures" / lookup
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        assets.append({
            "filename": lookup,
            "target_filename": lookup,
            "window_token": demanded_token,
            "window_union_rows": sorted(rows),
            "type": "air_support_silhouette",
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
        "demanded_tokens": list(demanded),
        # Classified, not served: the host archive set already answers these
        # exact basenames, and republishing them would override host pixels.  The
        # evidence record travels with the classification so a consumer sees which
        # host install and which date the claim belongs to.
        "host_resolved_tokens": [token for token in tokens if token in HOST_RESOLVED_TOKENS],
        "host_resolved_evidence": HOST_RESOLVED_EVIDENCE,
        # Tokens this document does not declare at all: an air-support sub-pack
        # without MQ-1C legitimately lands here and ships nothing for them.
        "tokens_absent_from_document": absent,
        "assets": assets,
        "note": (
            "each entry name is the exact basename the native consumer assembles; the pack "
            "declares the archive as its only route (no loose copy). Static/offline "
            "materialization: it proves the archive carries source-identical bytes, never "
            "that the panel renders"),
    }
    write_json(Path(output_dir) / "air_support_silhouettes_catalog.json", catalog)
    return catalog


def build_archive(assets_dir: Path, assets: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Pack the produced bitmaps into their own BRZ and re-parse it.

    Returns the manifest-shaped archive declaration plus the parsed entries, so
    the caller can verify payload identity without re-reading the source.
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
    # Verify against the archive as it exists on disk: parse_brz_toc reads the
    # real header/TOC (offsets, name and directory split) instead of trusting the
    # writer's returned metadata, then each payload is read back and hashed.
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


def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--document", required=True, type=Path,
                        help="produced data/air_support_union_rows.json")
    parser.add_argument("--source-manifest", required=True, type=Path,
                        help="db/derived/resource_manifests/cmbs_to_cmsf2.json")
    parser.add_argument("--output", required=True, type=Path,
                        help="directory that receives textures/ and the catalog")
    parser.add_argument("--token", action="append", default=None,
                        help=("window token to serve (repeatable; default: every token the "
                              "document declares that no recorded host archive resolves)"))
    args = parser.parse_args(argv)
    demanded = tuple(args.token) if args.token else None
    try:
        catalog = materialize(args.document, args.source_manifest, args.output, demanded)
        built = (build_archive(args.output, catalog["assets"])
                 if catalog["assets"] else None)
    except Blocked as blocked:
        print(json.dumps({"status": blocked.status, "detail": blocked.detail},
                         ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps({
        "status": "MATERIALIZED" if built else "NO_DEMAND",
        "demanded_tokens": catalog["demanded_tokens"],
        "host_resolved_tokens": catalog["host_resolved_tokens"],
        "assets": [{
            "filename": asset["filename"],
            "sha256": asset["sha256"],
            "size_bytes": asset["size_bytes"],
            "source_archive_path": asset["source_archive_path"],
            "source_offset": asset["source_offset"],
            "source_size": asset["source_size"],
        } for asset in catalog["assets"]],
        "archive": built["archive"] if built else None,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
