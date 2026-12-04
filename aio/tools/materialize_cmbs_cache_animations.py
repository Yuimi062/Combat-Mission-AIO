#!/usr/bin/env python3
"""Copy only exact, previously identified CMBS cache animation TOC payloads."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
QUERY_SCHEMA = "aio-cmbs-cache-turn-animation-toc-query.v1"
REPORT_SCHEMA = "aio-cmbs-cache-turn-animation-materialization.v1"


def _load_parser():
    spec = importlib.util.spec_from_file_location("aio_brz_tool", ROOT / "tools" / "brz_tool.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not load tools/brz_tool.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.parse_brz_toc


parse_brz_toc = _load_parser()


def _archive_index(query_manifest: dict[str, Any]) -> dict[str, str]:
    entries = query_manifest.get("archives")
    if not isinstance(entries, list):
        raise ValueError("query manifest archive list is missing")
    allowed: dict[str, str] = {}
    for item in entries:
        name, path = item.get("archive"), item.get("archive_path")
        if not isinstance(name, str) or not isinstance(path, str):
            raise ValueError("invalid archive declaration in query")
        allowed[name] = path
    manifest_path = ROOT / query_manifest["path"]
    actual = json.loads(manifest_path.read_text(encoding="utf-8"))
    paths = actual.get("archives_indexed") or []
    declared_paths: set[str] = set()
    if isinstance(paths, list):
        for item in paths:
            if isinstance(item, str):
                declared_paths.add(os.path.normcase(os.path.normpath(item)))
            elif isinstance(item, dict) and isinstance(item.get("archive_path"), str):
                declared_paths.add(os.path.normcase(os.path.normpath(item["archive_path"])))
    if not actual:
        raise ValueError(f"empty manifest: {manifest_path}")
    for name, path in allowed.items():
        if os.path.normcase(os.path.normpath(path)) not in declared_paths:
            raise ValueError(f"query archive is not present in manifest: {name} -> {path}")
        if not Path(path).is_file():
            raise FileNotFoundError(f"declared archive unavailable: {path}")
    return allowed


def _toc_entry(archive_path: str, match: dict[str, Any], cache: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    key = os.path.normcase(os.path.abspath(archive_path))
    if key not in cache:
        with open(archive_path, "rb") as f:
            _version, _count, _toc_size, entries = parse_brz_toc(f)
        cache[key] = entries
    found = [e for e in cache[key]
             if e["dir"] == match.get("dir")
             and e["name"] == match.get("filename")
             and e["offset"] == match.get("toc_offset")
             and e["size"] == match.get("toc_entry_size")]
    if len(found) != 1:
        raise ValueError(f"exact TOC coordinate verification found {len(found)} entries")
    return found[0]


def _read_payload(path: str, entry: dict[str, Any]) -> bytes:
    with open(path, "rb") as f:
        f.seek(entry["offset"])
        payload = f.read(entry["size"])
    if len(payload) != entry["size"]:
        raise IOError(f"short read: expected {entry['size']}, got {len(payload)}")
    return payload


def _safe_filename(filename: Any) -> str:
    if not isinstance(filename, str) or not filename.lower().endswith(".ani"):
        raise ValueError("candidate filename is not an .ani basename")
    if filename in {".", ".."} or Path(filename).name != filename or PureWindowsPath(filename).name != filename:
        raise ValueError("candidate filename is not a safe basename")
    if any(ch in filename for ch in ("/", "\\", ":", "\0")):
        raise ValueError("candidate filename contains a path or drive separator")
    return filename


def materialize(query_path: Path, output_dir: Path, report_path: Path) -> dict[str, Any]:
    if report_path.exists():
        raise FileExistsError(f"refusing to overwrite report: {report_path}")
    query = json.loads(query_path.read_text(encoding="utf-8"))
    if query.get("schema") != QUERY_SCHEMA:
        raise ValueError(f"unsupported query schema: {query.get('schema')!r}")
    source_archives = _archive_index(query["manifests"]["source"])
    host_preparation_error = None
    try:
        host_archives = _archive_index(query["manifests"]["host"])
    except Exception as exc:
        host_archives = {}
        host_preparation_error = f"{type(exc).__name__}: {exc}"
    source = query["titles"]["source"]
    host = query["titles"]["host"]
    host_by_name: dict[str, list[dict[str, Any]]] = {}
    for item in host.get("found_candidates", []):
        host_by_name.setdefault(item.get("filename"), []).extend(item.get("toc_matches", []))

    report_path.parent.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    if not output_dir.is_dir():
        raise ValueError(f"output path is not a directory: {output_dir}")
    toc_cache: dict[str, list[dict[str, Any]]] = {}
    rows: list[dict[str, Any]] = []
    for candidate in source.get("found_candidates", []):
        row: dict[str, Any] = {
            "native_requested_filename": candidate.get("filename"),
            "stem": candidate.get("stem"),
            "posture": candidate.get("posture"),
            "direction": candidate.get("direction"),
            "cache_rows": candidate.get("cache_rows", []),
            "source_toc_match": None,
            "host_toc_matches": host_by_name.get(candidate.get("filename"), []),
            "materialization_status": None,
            "host_byte_comparison": None,
        }
        matches = candidate.get("toc_matches", [])
        if len(matches) != 1:
            row["materialization_status"] = "SOURCE_TOC_MATCH_NOT_UNIQUE"
            row["failure"] = f"query has {len(matches)} source TOC matches; none selected"
            rows.append(row)
            continue
        match = matches[0]
        row["source_toc_match"] = match
        try:
            filename = _safe_filename(candidate.get("filename"))
            if match.get("filename") != filename:
                raise ValueError("candidate and source TOC filename differ")
            if source_archives.get(match.get("archive")) != match.get("archive_path"):
                raise ValueError("source archive path is not the declared query manifest path")
            source_entry = _toc_entry(match["archive_path"], match, toc_cache)
            source_payload = _read_payload(match["archive_path"], source_entry)

            target = output_dir / filename
            if target.exists():
                raise FileExistsError(f"refusing to overwrite existing output: {target}")
            with target.open("xb") as out:
                out.write(source_payload)
            row["output_file"] = str(target)
            row["payload_bytes"] = len(source_payload)
            row["materialization_status"] = "SOURCE_PAYLOAD_COPIED"

            host_matches = row["host_toc_matches"]
            try:
                if host_preparation_error is not None:
                    row["host_byte_comparison"] = {
                        "status": "HOST_COMPARISON_FAILED",
                        "host_toc_matches": host_matches,
                        "failure": host_preparation_error,
                    }
                elif len(host_matches) != 1:
                    row["host_byte_comparison"] = {
                        "status": "HOST_TOC_MATCH_NOT_UNIQUE" if host_matches else "HOST_EXACT_FILENAME_NOT_FOUND",
                        "match_count": len(host_matches),
                    }
                else:
                    host_match = host_matches[0]
                    if host_archives.get(host_match.get("archive")) != host_match.get("archive_path"):
                        raise ValueError("host archive path is not the declared query manifest path")
                    host_entry = _toc_entry(host_match["archive_path"], host_match, toc_cache)
                    host_payload = _read_payload(host_match["archive_path"], host_entry)
                    row["host_byte_comparison"] = {
                        "status": "BYTEWISE_EQUAL" if source_payload == host_payload else "BYTEWISE_DIFFERENT",
                        "host_toc_match": host_match,
                        "host_payload_bytes": len(host_payload),
                    }
                    del host_payload
            except Exception as exc:
                row["host_byte_comparison"] = {
                    "status": "HOST_COMPARISON_FAILED",
                    "host_toc_matches": host_matches,
                    "failure": f"{type(exc).__name__}: {exc}",
                }
            del source_payload
        except Exception as exc:
            row["materialization_status"] = "FAILED"
            row["failure"] = f"{type(exc).__name__}: {exc}"
        rows.append(row)

    report = {
        "schema": REPORT_SCHEMA,
        "scope": "exact source cache-turn ANI payload copies only; no archive-wide extraction",
        "claims": {
            "ani_parsed": False,
            "runtime_compatibility_verified": False,
            "deployed": False,
            "runtime_loaded": False,
            "identity_mapping_changed": False,
        },
        "query_file": str(query_path),
        "output_dir": str(output_dir),
        "report_path": str(report_path),
        "host_preparation_error": host_preparation_error,
        "materialized_count": sum(r.get("materialization_status") == "SOURCE_PAYLOAD_COPIED" for r in rows),
        "failed_or_unselected_count": sum(r.get("materialization_status") != "SOURCE_PAYLOAD_COPIED" for r in rows),
        "source_found_candidate_count": len(source.get("found_candidates", [])),
        "source_missing_candidates": source.get("missing_candidates", []),
        "source_missing_candidate_count": len(source.get("missing_candidates", [])),
        "rows": rows,
    }
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--query", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    report = materialize(args.query.resolve(), args.output_dir.resolve(), args.report.resolve())
    print(json.dumps({k: report[k] for k in ("materialized_count", "failed_or_unselected_count", "source_missing_candidate_count", "report_path") if k in report}, ensure_ascii=False))
    print(f"Report: {args.report.resolve()}")


if __name__ == "__main__":
    main()
