#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read-only access to one unified CMBS source export directory.

The unified generator (``aio/tools/source_generator_cmbs.py`` →
``source_generator_cmbs.generate``) writes one export directory per run. This
module is the shared reader for that export: consumers read the already
exported canonical records instead of running a second parse or a new
hand-made capture.

``export_dir`` is the generator's output root, not a loaded document. It must
contain ``run_index.json`` (schema ``aio.cmx2.source-generator-run/v1``); every
other artifact path comes from that index's
``outputs[].path_from_output_dir`` entries and is then verified to exist. The
export's own index therefore stays the single declaration of its layout.

Records are returned exactly as the extractor wrote them
(``cmx2-aio-source-fields/v1``): ``entity_type``, ``source_index``,
``raw_va``, ``raw_offset``, ``raw_size``, ``raw_bytes``, ``decoded_fields``,
``unknown_spans``, ``overlap_spans``, ``byte_accounting``, ``note``, plus the
record's ``source_title``/``source_version``. Nothing is renamed, filtered by
host availability, or re-encoded. Lists keep the export order and are never
re-keyed by ``source_index``, so a duplicate index stays visible instead of
being overwritten.

States this reader distinguishes:

* missing input — no export directory, ``run_index.json`` or declared artifact
  file → ``SourceRecordInputError``;
* invalid/inconsistent input — bad JSON, wrong schema, or record counts /
  identity that disagree with the export's ``run_index.json`` →
  ``SourceRecordInputError``;
* unknown family — an ``entity_type`` the export neither declares nor emitted
  (a typo) → ``SourceRecordInputError`` naming the known families;
* fallback family — an ``entity_type`` the generator emitted but left outside
  the declared domain order is accepted, exactly as
  ``parser_cmbs.order_source_field_records`` keeps such records;
* legal empty family — a declared family with zero rows in this export (for
  example a personnel family when the generator ran with
  ``--skip-personnel``) → an empty list, never an error.

One ``read_many`` call parses the source-fields document once and keeps only
the requested families as references into that parse; the rest of the parsed
graph (other families, closure, text sections) is released before the call
returns. Records are shared, read-only objects: callers must not mutate them.
There is no process-wide cache — hold one reader and batch the families you
need.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

SOURCE_FIELDS_SCHEMA = "cmx2-aio-source-fields/v1"
RUN_INDEX_SCHEMA = "aio.cmx2.source-generator-run/v1"
RUN_INDEX_NAME = "run_index.json"

SOURCE_FIELDS_ROLE = "source_fields"
NAMES_ROLE = "normalized_names"

PathLike = Union[str, Path]


class SourceRecordInputError(Exception):
    """The export directory is missing, incomplete or internally inconsistent."""


def _read_json(path: Path, label: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as exc:
        raise SourceRecordInputError(
            f"cannot read {label} at {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SourceRecordInputError(
            f"invalid JSON in {label} at {path}: {exc}") from exc


def _normalize_entity_types(entity_types: Iterable[str]) -> List[str]:
    values = [entity_types] if isinstance(entity_types, str) \
        else list(entity_types)
    if not values:
        raise SourceRecordInputError(
            "entity_types must name at least one record family")
    for value in values:
        if not isinstance(value, str) or not value:
            raise SourceRecordInputError(
                f"entity_type must be a non-empty string, got {value!r}")
    return list(dict.fromkeys(values))


class SourceRecordReader:
    """One export directory, read on demand.

    Hold one instance and call ``read_many`` for the families a consumer needs,
    so one parse covers them all.
    """

    def __init__(self, export_dir: PathLike):
        self.export_dir = Path(export_dir).expanduser().resolve()
        self._run_index: Optional[Dict[str, Any]] = None
        self._outputs: Optional[Dict[str, Dict[str, Any]]] = None
        self._metadata: Optional[Dict[str, Any]] = None
        self._counts: Optional[Dict[str, int]] = None
        self._records: Dict[str, List[Dict[str, Any]]] = {}
        self._names: Optional[List[Dict[str, Any]]] = None

    # -- export structure ---------------------------------------------------

    def run_index(self) -> Dict[str, Any]:
        """The export's own run index document (small; cached on the reader)."""
        if self._run_index is None:
            path = self.export_dir / RUN_INDEX_NAME
            document = _read_json(path, "unified source export run index")
            if not isinstance(document, dict):
                raise SourceRecordInputError(
                    f"run index at {path} must be a JSON object")
            if document.get("schema") != RUN_INDEX_SCHEMA:
                raise SourceRecordInputError(
                    f"run index at {path} declares schema "
                    f"{document.get('schema')!r}; expected {RUN_INDEX_SCHEMA!r}")
            self._run_index = document
        return self._run_index

    def outputs(self) -> Dict[str, Dict[str, Any]]:
        """The run index's declared artifacts, keyed by role."""
        if self._outputs is None:
            entries = self.run_index().get("outputs")
            if not isinstance(entries, list):
                raise SourceRecordInputError(
                    "run index has no outputs list; the export layout is "
                    "undeclared")
            mapping: Dict[str, Dict[str, Any]] = {}
            for entry in entries:
                if not isinstance(entry, dict):
                    raise SourceRecordInputError(
                        "run index outputs entries must be JSON objects")
                role = entry.get("role")
                relative = entry.get("path_from_output_dir")
                if not isinstance(role, str) or not role:
                    raise SourceRecordInputError(
                        "run index output entry has no role")
                if not isinstance(relative, str) or not relative:
                    raise SourceRecordInputError(
                        f"run index output {role!r} has no "
                        f"path_from_output_dir")
                if role in mapping:
                    raise SourceRecordInputError(
                        f"run index declares output role {role!r} twice")
                mapping[role] = entry
            self._outputs = mapping
        return self._outputs

    def artifact_path(self, role: str) -> Path:
        """Absolute path of a declared artifact, verified to exist."""
        entry = self.outputs().get(role)
        if entry is None:
            raise SourceRecordInputError(
                f"the export declares no {role!r} artifact; declared roles: "
                f"{sorted(self.outputs())}")
        path = self.export_dir / entry["path_from_output_dir"]
        if not path.is_file():
            raise SourceRecordInputError(
                f"export artifact {role!r} is missing: {path}")
        return path

    def declared_domain_order(self) -> List[str]:
        """Schema-complete family order declared by the export's run index."""
        ordering = self.run_index().get("ordering") or {}
        section = ordering.get("source_field_records") or {}
        order = section.get("domain_order")
        if not isinstance(order, list) or not all(
                isinstance(item, str) and item for item in order):
            raise SourceRecordInputError(
                "run index ordering.source_field_records.domain_order is "
                "missing; the declared source families are unknown")
        return list(order)

    # -- record access ------------------------------------------------------

    def read(self, entity_type: str) -> List[Dict[str, Any]]:
        """Records of one declared family, in export order."""
        return self.read_many([entity_type])[entity_type]

    def read_many(
            self, entity_types: Iterable[str]) -> Dict[str, List[Dict[str, Any]]]:
        """Records of several families loaded with a single document parse.

        A family the export emits but leaves outside the declared domain order
        (the generator's documented fallback) is accepted: its existence is
        decided from the run index's own per-family counts when present, and
        otherwise from the same parse that loads the requested records. A typo
        is still an explicit error, and a declared family with zero rows is an
        empty list.
        """
        requested = _normalize_entity_types(entity_types)
        declared = set(self.declared_domain_order())
        declared.update(self._run_index_entity_type_counts())
        if self._counts is not None:
            declared.update(self._counts)
        absent = [name for name in requested if name not in declared]
        if absent and self._counts is None:
            # One parse decides: it keeps the requested records and yields the
            # artifact's own counts, so no separate metadata pass is needed.
            missing = [name for name in requested if name not in self._records]
            self._load_source_fields(missing)
            declared.update(self._counts or {})
            absent = [name for name in requested if name not in declared]
        if absent:
            raise SourceRecordInputError(
                f"unknown source entity_type(s) {absent!r}; this export "
                f"declares {sorted(declared)!r} (a declared family with zero "
                f"rows returns an empty list instead)")
        missing = [name for name in requested if name not in self._records]
        if missing:
            self._load_source_fields(missing)
        return {name: self._records[name] for name in requested}

    def _run_index_entity_type_counts(self) -> Dict[str, Any]:
        """Per-family counts the generating parse recorded (cheap, no parse)."""
        declared = (self.run_index().get("checks") or {}).get(
            "source_fields") or {}
        counts = declared.get("entity_type_counts")
        return counts if isinstance(counts, dict) else {}

    def metadata(self) -> Dict[str, Any]:
        """Header, geometry, counts and provenance of the source-fields artifact.

        Counts and geometry come from the same single parse that records use;
        the record graph itself is released, so this answers "what does this
        export contain" without holding every family.
        """
        if self._metadata is None:
            self._load_source_fields(())
        return self._metadata

    def names(self) -> List[Dict[str, Any]]:
        """The export's normalized Name dictionary entries."""
        if self._names is None:
            path = self.artifact_path(NAMES_ROLE)
            document = _read_json(path, "Name dictionary")
            if not isinstance(document, list):
                raise SourceRecordInputError(
                    f"Name dictionary at {path} must be a JSON array")
            for position, entry in enumerate(document):
                if not isinstance(entry, dict):
                    raise SourceRecordInputError(
                        f"Name dictionary entry #{position} at {path} is not a "
                        f"JSON object")
            self._names = document
        return self._names

    # -- loading ------------------------------------------------------------

    def _load_source_fields(self, keep_types: Iterable[str]) -> None:
        path = self.artifact_path(SOURCE_FIELDS_ROLE)
        document = _read_json(path, "source-fields artifact")
        if not isinstance(document, dict):
            raise SourceRecordInputError(
                f"source-fields artifact at {path} must be a JSON object")
        schema = document.get("schema")
        if schema != SOURCE_FIELDS_SCHEMA:
            raise SourceRecordInputError(
                f"source-fields artifact at {path} declares schema {schema!r}; "
                f"expected {SOURCE_FIELDS_SCHEMA!r}")
        records = document.get("records")
        if not isinstance(records, list):
            raise SourceRecordInputError(
                f"source-fields artifact at {path} has no records list")

        wanted = set(keep_types)
        kept: Dict[str, List[Dict[str, Any]]] = {name: [] for name in wanted}
        counts: Dict[str, int] = {}
        for position, record in enumerate(records):
            if not isinstance(record, dict):
                raise SourceRecordInputError(
                    f"source-field record #{position} at {path} is not a JSON "
                    f"object")
            entity_type = record.get("entity_type")
            if not isinstance(entity_type, str) or not entity_type:
                raise SourceRecordInputError(
                    f"source-field record #{position} at {path} has no typed "
                    f"entity_type")
            counts[entity_type] = counts.get(entity_type, 0) + 1
            if entity_type in wanted:
                kept[entity_type].append(record)
        total = len(records)

        metadata = self._build_metadata(document, path, counts, total)
        self._check_against_run_index(metadata, counts, total)

        # Only the requested families stay referenced; the rest of the parsed
        # graph (other families, closure, text sections) is released here.
        records = None
        document = None

        self._records.update(kept)
        self._counts = counts
        self._metadata = metadata

    def _build_metadata(self, document: Dict[str, Any], path: Path,
                        counts: Dict[str, int], total: int) -> Dict[str, Any]:
        layout = document.get("row_layouts")
        order = self.declared_domain_order()
        return {
            "export_dir": str(self.export_dir),
            "source_fields_path": str(path),
            "schema": document.get("schema"),
            "source_title": document.get("source_title"),
            "source_version": document.get("source_version"),
            "extractor": document.get("extractor"),
            "generated_at": document.get("generated_at"),
            "source_binary": document.get("source_binary"),
            "row_layouts": layout if isinstance(layout, dict) else {},
            "records_total": total,
            "entity_type_counts": dict(sorted(counts.items())),
            "declared_domain_order": order,
            "declared_entity_types": (
                list(order) + sorted(set(counts) - set(order))),
        }

    def _check_against_run_index(self, metadata: Dict[str, Any],
                                 counts: Dict[str, int], total: int) -> None:
        identity = self.run_index().get("identity") or {}
        title = identity.get("source_title")
        if title is not None and metadata["source_title"] != title:
            raise SourceRecordInputError(
                f"source-fields artifact declares source_title "
                f"{metadata['source_title']!r} but the run index declares "
                f"{title!r}")
        # source_version is recorded evidence, never a gate: the release of a
        # local exe is not established, so two documents may legitimately carry
        # different historical labels for the same layout.
        declared = (self.run_index().get("checks") or {}).get(
            "source_fields") or {}
        declared_total = declared.get("records")
        if isinstance(declared_total, int) and declared_total != total:
            raise SourceRecordInputError(
                f"source-fields artifact carries {total} records but the run "
                f"index records {declared_total}; the export is inconsistent")
        declared_counts = declared.get("entity_type_counts")
        if isinstance(declared_counts, dict):
            expected = {str(key): value
                        for key, value in declared_counts.items()}
            if expected != counts:
                raise SourceRecordInputError(
                    f"source-fields artifact entity_type_counts {counts!r} "
                    f"disagree with the run index's {expected!r}")


def open_source_records(export_dir: PathLike) -> SourceRecordReader:
    """Creates a reader for one export directory (no process-wide cache)."""
    return SourceRecordReader(export_dir)


def read_source_records(export_dir: PathLike,
                        entity_type: str) -> List[Dict[str, Any]]:
    """Records of one declared family, unchanged from the export.

    The returned list holds shared read-only record objects in export order;
    mutating them mutates the reader's copy. Use ``open_source_records`` and
    ``read_many`` when several families are needed (one parse for all).
    """
    return open_source_records(export_dir).read(entity_type)


def read_source_record_metadata(export_dir: PathLike) -> Dict[str, Any]:
    """Schema, geometry, counts and provenance of the export's source fields."""
    return open_source_records(export_dir).metadata()


def read_station_private_descriptors(export_dir: PathLike) -> Dict[str, Any]:
    """The export's station private descriptor document and reference map.

    Reads ``vehicle_station_source.station_private_descriptors`` /
    ``.station_private_descriptor_refs`` from the source-fields artifact (one
    parse, through the same reader the record families use).  An export written
    before private station descriptors existed carries neither key; that is an
    absent input, not an error — the caller keeps every unresolved descriptor
    blocked instead of inventing references.  A partially present pair is an
    error.
    """
    reader = open_source_records(export_dir)
    path = reader.artifact_path(SOURCE_FIELDS_ROLE)
    document = _read_json(path, "source-fields artifact")
    station = document.get("vehicle_station_source")
    if not isinstance(station, dict):
        return {"refs": {}, "document": None,
                "note": "export has no vehicle_station_source section"}
    refs = station.get("station_private_descriptor_refs")
    private = station.get("station_private_descriptors")
    if refs is None and private is None:
        return {"refs": {}, "document": None,
                "note": ("export predates station private descriptors; every "
                         "unresolved descriptor stays blocked")}
    if refs is None or private is None:
        raise SourceRecordInputError(
            f"vehicle_station_source at {path} carries only one of "
            f"station_private_descriptor_refs/station_private_descriptors; the "
            f"export is inconsistent")
    if not isinstance(refs, dict) or not isinstance(private, dict):
        raise SourceRecordInputError(
            f"station private descriptor sections at {path} must be JSON objects")
    schema = private.get("schema")
    if schema != "aio.station-private-descriptors.v2":
        raise SourceRecordInputError(
            f"station_private_descriptors at {path} declares schema {schema!r}; "
            f"expected 'aio.station-private-descriptors.v2' (physical 28-byte "
            f"rows: 24-byte payload after the id).  A v1 document carries a "
            f"28-byte read from the class base whose last four bytes are the next "
            f"row's id; re-export the station private descriptors instead of "
            f"accepting it")
    rows = private.get("rows")
    if not isinstance(rows, list):
        raise SourceRecordInputError(
            f"station_private_descriptors at {path} carries no rows array")
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise SourceRecordInputError(
                f"station_private_descriptors row {index} at {path} is not an object")
        payload = row.get("payload_hex")
        if not isinstance(payload, str) or len(payload) != 48:
            raise SourceRecordInputError(
                f"station_private_descriptors row {index} at {path} must carry a "
                f"24-byte payload_hex; a 28-byte value is the class-base window and "
                f"includes the next row's id")
    return {"refs": refs, "document": private}
