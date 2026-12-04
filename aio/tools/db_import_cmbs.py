#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Import one unified CMBS source export into the CMX2 intermediate database.

The single source parse belongs to the unified generator
(``aio/tools/source_generator_cmbs.py``). This entry point no longer opens the
CMBS executable: it consumes the generator's export directory and copies the
already exported artifacts, byte for byte, into the database layout the rest of
the toolchain reads:

  dictionaries/cmbs_names.json        <- normalized/cmbs_names.json
  sourcerecords/cmbs_formations.json  <- raw/cmbs_formations.json
  formations/cmbs.json                <- normalized/cmbs_formations.json
  sourcerecords/cmbs_vehicles.json    <- raw/cmbs_vehicles.json
  units/cmbs_vehicles.json            <- normalized/cmbs_vehicles.json
  nations/cmbs.json                   <- normalized/cmbs_nations.json
  derived/source_fields/cmbs.json     <- source_fields/cmbs_source_fields.json

Nothing is re-extracted, re-normalized or host-converted, so the source and
host stages stay separate. The export's own ``run_index.json`` is the authority
for the artifact layout: each source path comes from its
``outputs[].path_from_output_dir`` entry, and every copy is verified against the
``size_bytes``/``sha256`` the generator recorded for that artifact. The
list-shaped artifacts are additionally parsed once to count records against the
index's declared counts; the large source-fields document is not re-parsed here
(its digest proves byte identity, and its declared per-family counts are
reported from the index).

Usage:
  python aio/tools/db_import_cmbs.py \
      --export-dir aio/.tmp/unified-source-g10-r5-20261105 \
      --db-dir aio/db
"""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import source_record_input as source_input  # noqa: E402

SOURCE_TITLE = "CMBS"
SUMMARY_SCHEMA = "aio.cmx2.db-import/v1"

# (run_index output role, database-relative target, expected JSON container)
DB_LAYOUT: Tuple[Tuple[str, str, str], ...] = (
    ("normalized_names", "dictionaries/cmbs_names.json", "list"),
    ("raw_formations", "sourcerecords/cmbs_formations.json", "list"),
    ("normalized_formations", "formations/cmbs.json", "list"),
    ("raw_vehicles", "sourcerecords/cmbs_vehicles.json", "list"),
    ("normalized_vehicles", "units/cmbs_vehicles.json", "list"),
    ("normalized_nations", "nations/cmbs.json", "list"),
    ("source_fields", "derived/source_fields/cmbs.json", "object"),
)

EXIT_OK = 0
EXIT_INPUT = 1
EXIT_MISMATCH = 2

CHUNK_SIZE = 4 * 1024 * 1024


class DbImportError(Exception):
    """The export directory cannot be imported as declared."""

    def __init__(self, message: str, exit_code: int = EXIT_INPUT):
        super().__init__(message)
        self.exit_code = exit_code


def _declared_count(entry: Dict[str, Any]) -> Optional[int]:
    counts = entry.get("record_counts")
    if isinstance(counts, dict):
        value = counts.get("records")
        if type(value) is int:
            return value
    return None


def _copy_with_digest(source: Path, temporary: Path) -> Dict[str, Any]:
    """Copies one artifact and hashes the bytes it actually wrote."""
    digest = hashlib.sha256()
    size = 0
    with open(source, "rb") as reader, open(temporary, "wb") as writer:
        for chunk in iter(lambda: reader.read(CHUNK_SIZE), b""):
            digest.update(chunk)
            size += len(chunk)
            writer.write(chunk)
    return {"size_bytes": size, "sha256": digest.hexdigest()}


def _digest_file(source: Path) -> Dict[str, Any]:
    """Hashes one artifact without writing anything (dry-run path)."""
    digest = hashlib.sha256()
    size = 0
    with open(source, "rb") as reader:
        for chunk in iter(lambda: reader.read(CHUNK_SIZE), b""):
            digest.update(chunk)
            size += len(chunk)
    return {"size_bytes": size, "sha256": digest.hexdigest()}


def _write_atomic(target: Path, payload: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    with open(temporary, "wb") as handle:
        handle.write(payload)
    os.replace(temporary, target)


def _verify_declared_digest(role: str, observed: Dict[str, Any],
                            entry: Dict[str, Any]) -> bool:
    """Refuses an artifact whose bytes disagree with the run index."""
    declared_sha = entry.get("sha256")
    declared_size = entry.get("size_bytes")
    if isinstance(declared_size, int) and declared_size != observed["size_bytes"]:
        raise DbImportError(
            f"{role}: copied {observed['size_bytes']} bytes but run_index "
            f"declares {declared_size}", EXIT_MISMATCH)
    if isinstance(declared_sha, str) and declared_sha.lower() != observed["sha256"]:
        raise DbImportError(
            f"{role}: copied sha256 {observed['sha256']} but run_index declares "
            f"{declared_sha}", EXIT_MISMATCH)
    return isinstance(declared_sha, str)


def _import_list_artifact(reader: source_input.SourceRecordReader,
                          role: str, target: Path,
                          entry: Dict[str, Any],
                          dry_run: bool) -> Dict[str, Any]:
    """Validates a list artifact, then writes the identical bytes."""
    source = reader.artifact_path(role)
    payload = source.read_bytes()
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DbImportError(
            f"{role}: {source} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(document, list):
        raise DbImportError(
            f"{role}: {source} must be a JSON array, got "
            f"{type(document).__name__}")
    for position, item in enumerate(document):
        if not isinstance(item, dict):
            raise DbImportError(
                f"{role}: record #{position} in {source} is not a JSON object")
    declared = _declared_count(entry)
    if declared is not None and declared != len(document):
        raise DbImportError(
            f"{role}: {source} carries {len(document)} records but run_index "
            f"declares {declared}", EXIT_MISMATCH)
    size_bytes = len(payload)
    sha256 = hashlib.sha256(payload).hexdigest()
    observed = {"size_bytes": size_bytes, "sha256": sha256}
    digest_declared = _verify_declared_digest(role, observed, entry)
    if not dry_run:
        _write_atomic(target, payload)
    evidence = {
        "role": role,
        "source": str(source),
        "target": str(target),
        "size_bytes": size_bytes,
        "sha256": sha256,
        "sha256_matches_run_index": digest_declared,
        "records": len(document),
        "records_parsed": True,
        "records_source": (
            "parsed from the source artifact; the same bytes are written"),
        "declared_records": declared,
        "records_match_declared": (
            None if declared is None else declared == len(document)),
    }
    document = None
    payload = None
    return evidence


def _import_streamed_artifact(reader: source_input.SourceRecordReader,
                              role: str, target: Path,
                              entry: Dict[str, Any],
                              dry_run: bool,
                              declared_records: Optional[int]) -> Dict[str, Any]:
    """Copies the large source-fields document without re-parsing it here."""
    source = reader.artifact_path(role)
    if dry_run:
        observed = _digest_file(source)
        digest_declared = _verify_declared_digest(role, observed, entry)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        observed = _copy_with_digest(source, temporary)
        try:
            digest_declared = _verify_declared_digest(role, observed, entry)
        except DbImportError:
            if temporary.exists():
                temporary.unlink()
            raise
        os.replace(temporary, target)
    return {
        "role": role,
        "source": str(source),
        "target": str(target),
        "size_bytes": observed["size_bytes"],
        "sha256": observed["sha256"],
        "sha256_matches_run_index": digest_declared,
        "records": declared_records,
        "records_parsed": False,
        "records_source": (
            "run_index.checks.source_fields.entity_type_counts "
            "(artifact not re-parsed by this importer)"),
        "declared_records": declared_records,
        "records_match_declared": None,
    }


def _check_export_identity(reader: source_input.SourceRecordReader) -> Dict[str, Any]:
    run_index = reader.run_index()
    identity = run_index.get("identity") or {}
    title = identity.get("source_title")
    version = identity.get("source_version")
    if title != SOURCE_TITLE:
        raise DbImportError(
            f"export declares source_title {title!r}; the cmbs_* database "
            f"layout requires {SOURCE_TITLE!r}")
    # No CMBS release is required or compared: the local exe's release is never
    # established, so an export legitimately carries no version label.
    version = version if isinstance(version, str) else None
    statement = identity.get("extractor_declared_source_title")
    if statement is not None and statement != SOURCE_TITLE:
        raise DbImportError(
            f"export extractor declared source_title {statement!r}; expected "
            f"{SOURCE_TITLE!r}")
    status = run_index.get("status")
    if status not in ("OK", "FAILED_CHECKS"):
        raise DbImportError(f"export run index status is {status!r}")
    return {
        "source_title": title,
        "source_version": version,
        "run_index_status": status,
        "run_index_exit_code": run_index.get("exit_code"),
        "run_index_generated_at_utc": run_index.get("generated_at_utc"),
        "binary_version_detection": identity.get("binary_version_detection"),
    }


def _declared_source_field_counts(reader: source_input.SourceRecordReader,
                                  entry: Dict[str, Any]) -> Tuple[
                                      Optional[int], Dict[str, int]]:
    checks = reader.run_index().get("checks") or {}
    section = checks.get("source_fields") or {}
    total = section.get("records")
    counts = section.get("entity_type_counts")
    if type(total) is not int:
        counts_entry = entry.get("record_counts") or {}
        total = counts_entry.get("records")
        counts = counts_entry.get("entity_type_counts")
    if not isinstance(counts, dict):
        counts = {}
    return (total if type(total) is int else None), dict(counts)


def run_import(export_dir: Path, db_dir: Path,
               dry_run: bool = False) -> Dict[str, Any]:
    """Copies one export into the database layout and returns its evidence."""
    reader = source_input.open_source_records(export_dir)
    identity = _check_export_identity(reader)
    declared_fields, declared_counts = _declared_source_field_counts(
        reader, reader.outputs().get(source_input.SOURCE_FIELDS_ROLE) or {})

    files: List[Dict[str, Any]] = []
    for role, relative, container in DB_LAYOUT:
        entry = reader.outputs().get(role)
        if entry is None:
            raise DbImportError(
                f"export declares no {role!r} artifact; declared roles: "
                f"{sorted(reader.outputs())}")
        declared_schema = entry.get("schema")
        if role == source_input.SOURCE_FIELDS_ROLE:
            if declared_schema != source_input.SOURCE_FIELDS_SCHEMA:
                raise DbImportError(
                    f"export declares source-fields schema {declared_schema!r}; "
                    f"expected {source_input.SOURCE_FIELDS_SCHEMA!r}")
        target = db_dir / relative
        if container == "list":
            evidence = _import_list_artifact(
                reader, role, target, entry, dry_run)
        else:
            evidence = _import_streamed_artifact(
                reader, role, target, entry, dry_run, declared_fields)
        files.append(evidence)

    archive = archive_declared_outputs(export_dir, db_dir, dry_run=dry_run)
    failures = ([] if declared_fields is not None
                else ["source_fields"])
    summary = {
        "schema": SUMMARY_SCHEMA,
        "status": "OK" if not failures else "INCOMPLETE_DECLARATION",
        "dry_run": dry_run,
        "export_dir": str(reader.export_dir),
        "db_dir": str(db_dir.resolve()),
        "identity": identity,
        "source_field_records": declared_fields,
        "source_field_entity_type_counts": declared_counts,
        "source_field_record_count_source": (
            "run_index.checks.source_fields (declared by the generating parse)"),
        "files": files,
        "files_total": len(files),
        "source_export_archive": archive,
        "bytes_total": sum(item["size_bytes"] for item in files),
        "records_total_for_list_artifacts": sum(
            item["records"] for item in files
            if item.get("records_parsed")
            and isinstance(item.get("records"), int)),
        "declaration_warnings": [
            f"{name}: run index declares no record count" for name in failures],
        "notes": [
            "no executable was opened by this importer; the export is the only "
            "input",
            "artifacts are copied byte for byte: no re-extraction, "
            "re-normalization or host conversion is applied",
            "the list artifacts were parsed only to count records; the "
            "source-fields document was verified by size/sha256 instead of a "
            "second parse",
            "every artifact the export declares is also archived under "
            "derived/source_export/ with its own size/sha256, so a later "
            "re-generation from db/ keeps the families this layout does not "
            "copy; the export directory stays authoritative",
        ],
    }
    return summary


SOURCE_ARCHIVE_DIR = "derived/source_export"

def archive_declared_outputs(export_dir: Path, db_dir: Path,
                             dry_run: bool = False) -> Dict[str, Any]:
    """Copies every artifact the export declares into ``derived/source_export``.

    The database layout above is a fixed 7-role consumer view: a later
    re-generation from ``db/`` would otherwise lose every family the export
    carries that those 7 roles do not mention.  This pass keeps the whole
    declared source under ``derived/source_export/<path_from_output_dir>``,
    byte for byte, with the run index's own ``size_bytes``/``sha256`` checked on
    the bytes actually written, plus an index of what was stored.

    This is a source mirror, not a capability claim: archiving a family does not
    mean it is converted, validated or consumed by the host.  The export
    directory stays the authoritative input for every downstream stage.
    """
    reader = source_input.open_source_records(export_dir)
    outputs = reader.outputs()
    entries: List[Dict[str, Any]] = []
    for role in sorted(outputs):
        entry = outputs[role]
        relative = entry["path_from_output_dir"]
        declared = Path(relative)
        if declared.is_absolute():
            raise DbImportError(
                f"export declares {role!r} with an absolute path {relative!r}; "
                f"an output path must be relative to the export directory")
        if ".." in declared.parts:
            raise DbImportError(
                f"export declares {role!r} with a parent reference {relative!r}; "
                f"an output path may not escape the export directory")
        archive_root = (db_dir / SOURCE_ARCHIVE_DIR).resolve()
        source = (reader.export_dir / declared).resolve()
        export_root = reader.export_dir.resolve()
        if export_root != source and export_root not in source.parents:
            raise DbImportError(
                f"export declares {role!r} at {relative!r}, which resolves outside "
                f"the export directory {export_root}")
        target = (archive_root / declared).resolve()
        if archive_root != target and archive_root not in target.parents:
            raise DbImportError(
                f"archive target for {role!r} would resolve outside "
                f"{archive_root}")
        if not source.is_file():
            raise DbImportError(
                f"export declares {role!r} at {relative!r} but the file is "
                f"missing: {source}")
        observed = (_digest_file(source) if dry_run
                    else _import_any_artifact(source, target))
        declared_size = entry.get("size_bytes")
        declared_sha = entry.get("sha256")
        if type(declared_size) is int and declared_size != observed["size_bytes"]:
            raise DbImportError(
                f"{role}: archive wrote {observed['size_bytes']} bytes, the run "
                f"index declares {declared_size}", EXIT_MISMATCH)
        if isinstance(declared_sha, str) and declared_sha and declared_sha != observed["sha256"]:
            raise DbImportError(
                f"{role}: archive digest {observed['sha256']} disagrees with the "
                f"run index's {declared_sha}", EXIT_MISMATCH)
        entries.append({
            "role": role,
            "path_from_output_dir": relative,
            "db_relative": f"{SOURCE_ARCHIVE_DIR}/{relative}",
            "size_bytes": observed["size_bytes"],
            "sha256": observed["sha256"],
            "declared_size_bytes": declared_size,
            "declared_sha256": declared_sha,
            "declared_schema": entry.get("schema"),
            "copied_into_consumer_layout": role in DB_LAYOUT_ROLES,
        })
    # The run index itself is the layout declaration every reader needs; without
    # its own bytes a mirror cannot be re-opened as an export at all.
    run_index_source = reader.export_dir / source_input.RUN_INDEX_NAME
    run_index_target = archive_root / source_input.RUN_INDEX_NAME
    if dry_run:
        run_index_copy = _digest_file(run_index_source)
    else:
        run_index_copy = _import_any_artifact(run_index_source, run_index_target)
    index = {
        "schema": "aio.cmx2.source-export-archive/v1",
        "run_index": {
            "db_relative": f"{SOURCE_ARCHIVE_DIR}/{source_input.RUN_INDEX_NAME}",
            "schema": source_input.RUN_INDEX_SCHEMA,
            **run_index_copy,
        },
        "source_title": SOURCE_TITLE,
        "export_dir": str(reader.export_dir),
        "stored_under": SOURCE_ARCHIVE_DIR,
        "authority": ("the export directory remains the authoritative input for "
                      "every downstream stage; this copy only keeps the declared "
                      "source bytes available to a later re-generation from db/"),
        "not_a_capability_claim": ("archiving a family does not mean it is "
                                   "converted, validated or consumed by the host"),
        "outputs": entries,
        "files_total": len(entries),
        "bytes_total": sum(item["size_bytes"] for item in entries),
    }
    if not dry_run:
        _write_atomic(target_index := (archive_root / "archive_index.json"),
                      (json.dumps(index, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    return index


def _import_any_artifact(source: Path, target: Path) -> Dict[str, Any]:
    """Copies one artifact byte for byte through a temporary sibling."""
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    observed = _copy_with_digest(source, temporary)
    os.replace(temporary, target)
    return observed


DB_LAYOUT_ROLES = frozenset(role for role, _relative, _container in DB_LAYOUT)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Import one unified CMBS source export "
            "(source_generator_cmbs.generate output) into the CMX2 database "
            "layout. The CMBS executable is not read."),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--export-dir", type=Path, required=True,
                        help="unified source export root containing "
                             "run_index.json and source_fields/")
    parser.add_argument("--db-dir", type=Path, default=None,
                        help="database root to write (default: aio/db)")
    parser.add_argument("--dry-run", action="store_true",
                        help="verify and report without writing database files")
    parser.add_argument("--verbose", action="store_true",
                        help="print each artifact as it is imported to stderr")
    args = parser.parse_args(argv)

    aio_dir = Path(__file__).resolve().parent.parent
    db_dir = args.db_dir if args.db_dir is not None else (aio_dir / "db")

    try:
        summary = run_import(args.export_dir, db_dir, dry_run=args.dry_run)
    except source_input.SourceRecordInputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    except DbImportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        print(f"error: cannot read/write the import inputs: {exc}",
              file=sys.stderr)
        return EXIT_INPUT

    if args.verbose:
        for item in summary["files"]:
            print(
                f"{item['role']}: {item['source']} -> {item['target']} "
                f"({item['size_bytes']} bytes, sha256 {item['sha256'][:12]}..., "
                f"records={item['records']})", file=sys.stderr)
    if summary["identity"]["run_index_status"] != "OK":
        print(
            "warning: the export run index reports "
            f"{summary['identity']['run_index_status']} "
            f"(exit {summary['identity']['run_index_exit_code']}); the source "
            "records are imported as recorded", file=sys.stderr)

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
