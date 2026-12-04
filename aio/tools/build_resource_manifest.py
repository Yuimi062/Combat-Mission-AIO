#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build source-scoped resource dependencies from normalized AIO records.

This tool reads existing JSON IR, verified BRZ TOCs and the exact selected CMBS
MDR payloads of each vehicle's declared model entries. It does not infer hidden
references and never treats a same-stem file as a runtime dependency: a texture
row exists only for a material name that a parsed payload serializes. The output
is a pack-builder input manifest; asset payloads remain in their source archives
unless a later pack step explicitly collects them.

With --primary-resource-bindings it additionally binds the captured CMBS primary
getter's sound-definition requirements to exact source .wav entries through the
native FUN_006D2BD0 name/variant probe and gives every definition an AIO-private
target sound identity: the files ship as aio_cmbs_<name>[ <n>].wav and the
runtime module serves the matching private definition ids, so neither a host row
nor a third-party mod that owns the original name can serve or shadow the CMBS
audio.  --sound-export-dir writes those exact bytes under that private name plus
a catalog.  --sound-export-only builds just that sound binding/export, so a run
that needs its private sound identity does not depend on the full formation and
model manifest resolving.

--host-data is indexed as two providers: ``host`` (the game's own content) and
``self_output`` (this toolchain's earlier installation: the ``z_aio_*.brz``
archives, the loose ``Data\\z_aio`` payload root and any file carrying this
title's own ``aio_<title>_`` target name).  Only ``host`` bytes are reuse
evidence, so a rebuild never omits a file because a previous pack wrote it; the
excluded entries keep their provider, exclusion reason and sha256 in the
manifest for audit.  --self-output-path declares additional deployment roots
when the pack installs somewhere the namespace rules do not cover.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


TITLES = ("cmsf2", "cmcw", "cmbs", "cmbn", "cmrt", "cmfi", "cmfb")
ASSET_EXTENSIONS = (".mdr", ".mds", ".ani", ".bmp", ".wav")

# CMBS sound-definition table and the native name-probe path. FUN_006D2BD0
# reads the row name at 0x00D47AE4 + id*0x54, builds "<name>" / "<name> <n>"
# and asks FUN_00696B00, which appends ".wav" (0x00BAA690) and tests the
# archive-store map. FUN_006D0ED0 is the emitter. These are coordinates only;
# no sound name or id is hard-coded here.
CMBS_SOUND_DEFINITION_TABLE = {
    "program": "cmbs_unpacked.exe",
    "name_base_va": "0x00D47AE4",
    "stride_bytes": 84,
    "accepted_index_count": 1258,
    "name_window_bytes": 60,
    "fallback_entry": "0x006D2BD0",
    "emitter_entry": "0x006D0ED0",
    "extension_appender": "0x00696B00",
    "extension_bytes_va": "0x00BAA690",
    "extension": ".wav",
}

# The CMSF2 fallback FUN_006CA840 has the same bare-first / consecutive-number
# probe structure, the same 0x54 stride and emits through FUN_006C8B40 after
# FUN_0068EE90 appends ".wav" from 0x00BA805C.
CMSF2_SOUND_DEFINITION_TABLE = {
    "program": "CM Shock Force 2.exe",
    "name_base_va": "0x00E24E24",
    "stride_bytes": 84,
    "accepted_index_count": 1264,
    "fallback_entry": "0x006CA840",
    "emitter_entry": "0x006C8B40",
    "extension_appender": "0x0068EE90",
    "extension_bytes_va": "0x00BA805C",
    "extension": ".wav",
}

# AIO-private sound identity.  A ported CMBS primary row cannot point at a host
# definition row: the host rows are shared with the host's own units, and the
# engine rejects definition indices above 0x4EF.  The runtime module therefore
# serves ids from AIO_SOUND_PRIVATE_ID_BASE upward from its own rows, and every
# shipped file carries the adapter's title namespace prefix (see
# ``target_filename_prefix``) so neither a host row nor a third-party mod can
# serve or shadow the source audio.
#
# The id is a pure function of the source identity -- the definition index in its
# own name table -- and never of the registration order inside one pack.  Two
# packs, or a subset pack, that bind the same definition therefore get the same
# private id from the same name, and two different definitions can never share an
# id.  AIO_SOUND_PRIVATE_ID_BASE + the largest accepted source index (1257) stays
# inside the runtime module's 0x800..0x4800 private domain.
AIO_SOUND_PRIVATE_ID_BASE = 2048
AIO_SOUND_PRIVATE_SOURCE_ID_MIN = 1
AIO_SOUND_PRIVATE_SOURCE_ID_MAX = 16383  # keeps base + id inside 0x4800

# Host-store provider split.  A rebuild reads the same Data directory the last
# pack installed into, so the toolchain's own output is present there.  None of
# those bytes may be cited as "the host already carries this file": the pack
# writes them itself, and treating them as reuse is how a rebuild ends up
# shipping nothing.  Every classification below keeps its reason.
AIO_ARCHIVE_PREFIX = "z_aio_"          # every archive this toolchain installs
AIO_LOOSE_INSTALL_ROOT = "z_aio"       # loose install root under Data
HOST_PROVIDERS = ("host", "self_output")

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parents[1]
sys.path.insert(0, str(TOOLS_DIR))
from brz_tool import parse_brz_toc  # noqa: E402 - shared verified BRZ TOC reader
from parse_mdr_native_strings import CMBS_RIGID_PROFILE as CMBS_MDR_PROFILE, parse as parse_mdr  # noqa: E402
from vehicle_model_bindings import resolve_vehicle_model_bindings  # noqa: E402


def read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as stream:
        return json.load(stream)


def evidence(record: Dict[str, Any]) -> str:
    value = record.get("evidence")
    return value if value in {"VERIFIED", "INFERRED", "HYPOTHESIS", "UNKNOWN"} else "UNKNOWN"


def source_field(record: Dict[str, Any], key: str) -> Any:
    value = record.get(key)
    return value if isinstance(value, dict) else {}


def safe_stem(token: str) -> str:
    # Keep the original logical token separately. Never silently rewrite it.
    if not token or token in {".", ".."} or re.search(r'[<>:"/\\|?*\x00-\x1f]', token):
        raise ValueError(f"unsafe source asset token for a Windows filename: {token!r}")
    return token


def index_archive(path: Path) -> Dict[str, Any]:
    with path.open("rb") as stream:
        version, count, toc_size, entries = parse_brz_toc(stream)
    items: List[Dict[str, Any]] = []
    for entry in entries:
        virtual_path = "/".join(part for part in (entry.get("dir", "").replace("\\", "/"), entry["name"]) if part)
        items.append({
            "virtual_path": virtual_path,
            "filename": entry["name"],
            "extension": Path(entry["name"]).suffix.lower(),
            "offset": int(entry["offset"]),
            "size": int(entry["size"]),
        })
    return {
        "archive": path.name,
        "archive_path": str(path.resolve()),
        "format_version": int(version),
        "entry_count": int(count),
        "toc_size": int(toc_size),
        "entries": items,
    }


def index_loose_files(root: Path) -> List[Dict[str, Any]]:
    items = []
    for path in root.rglob("*"):
        if path.is_file() and path.suffix.lower() in ASSET_EXTENSIONS:
            items.append({
                "virtual_path": path.relative_to(root).as_posix(),
                "filename": path.name,
                "extension": path.suffix.lower(),
                "disk_path": str(path.resolve()),
                "size": path.stat().st_size,
            })
    return items


def resource_source(
    logical_name: str,
    title_entries: Dict[str, List[Dict[str, Any]]],
    host_entries: Dict[str, List[Dict[str, Any]]],
    self_output_entries: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Where one logical file name is available.

    ``host_entries`` holds provider ``host`` rows only, so ``HOST_FILENAME_PRESENT``
    always means the game itself carries the name.  Rows this toolchain installed
    are reported apart (``self_output_matches``) and change no status: a rebuild
    must not treat its own last output as host evidence.
    """
    exact = title_entries.get(logical_name.casefold(), [])
    if exact:
        return {"status": "SOURCE_ARCHIVE_ENTRY", "evidence": "VERIFIED", "source_matches": exact}
    host = host_entries.get(logical_name.casefold(), [])
    self_output = (self_output_entries or {}).get(logical_name.casefold(), [])
    self_output_view = [
        {"provider": row.get("provider", "self_output"),
         "exclusion_reason": row.get("exclusion_reason"),
         "filename": row.get("filename"),
         "archive_path": row.get("archive_path"),
         "disk_path": row.get("disk_path"),
         "virtual_path": row.get("virtual_path"),
         "size": row.get("size")}
        for row in self_output]
    if host:
        return {"status": "HOST_FILENAME_PRESENT", "evidence": "INFERRED",
                "host_matches": host, "self_output_matches": self_output_view}
    if title_entries:
        return {"status": "NOT_FOUND_IN_INDEXED_SOURCE", "evidence": "UNKNOWN",
                "source_matches": [], "self_output_matches": self_output_view}
    return {"status": "SOURCE_ASSET_INDEX_NOT_PROVIDED", "evidence": "UNKNOWN",
            "source_matches": [], "self_output_matches": self_output_view}


def parse_selected_cmbs_mdr(selected: Dict[str, Any], source_archives: Iterable[Path]) -> Dict[str, Any]:
    """Parse one exact, already-selected CMBS MDR archive entry in memory."""
    archive_path = Path(str(selected.get("archive_path", "")))
    if not archive_path.is_file():
        raise ValueError("selected CMBS MDR archive is unavailable")
    entry_offset = int(selected["offset"])
    entry_size = int(selected["size"])
    if entry_offset < 0 or entry_size <= 0:
        raise ValueError("selected CMBS MDR has invalid offset/size")
    indexed_paths = {str(Path(path).resolve()).casefold() for path in source_archives}
    if str(archive_path.resolve()).casefold() not in indexed_paths:
        raise ValueError("selected CMBS MDR archive is not among the indexed source archives")
    with archive_path.open("rb") as stream:
        stream.seek(entry_offset)
        payload = stream.read(entry_size)
    if len(payload) != entry_size:
        raise ValueError("selected CMBS MDR exact archive read was truncated")
    report = parse_mdr(payload, "CMBS", CMBS_MDR_PROFILE, selected)
    if report["format_profile"] != CMBS_MDR_PROFILE or report["payload_size"] != entry_size:
        raise ValueError("CMBS MDR structural parse did not match the selected exact payload")
    if not report["read_trace"] or int(report["read_trace"][-1]["end_offset"]) != entry_size:
        raise ValueError("CMBS MDR structural parse did not consume the selected payload to EOF")
    return report


def apply_cmbs_archive_selection(source_info: Dict[str, Any]) -> Dict[str, Any]:
    """Select the CMBS native winner while retaining every exact archive match.

    FUN_00695430 updates duplicate basename keys when the old archive path is
    lexically less than the incoming path. FUN_00705f30 applies tolower per
    byte and maps only backslash to 0x1e. A zero-offset candidate follows a
    separate unconditional-replacement branch, so this helper refuses to
    select when any candidate has offset 0.
    """
    matches = source_info.get("source_matches", [])
    if not matches:
        return source_info

    if any(int(match.get("offset", 0)) == 0 for match in matches):
        return {
            **source_info,
            "archive_selection": "UNKNOWN_ZERO_OFFSET_UPDATE_BRANCH",
            "archive_selection_evidence": {
                "program": "/cmbs_unpacked.exe",
                "duplicate_update": "FUN_00695430 @ 0x00695430 replaces unconditionally for new offset 0 when old offset is nonzero",
                "status": "UNKNOWN_ZERO_OFFSET_CANDIDATE",
            },
        }

    def native_path_key(match: Dict[str, Any]) -> Optional[Tuple[int, ...]]:
        path = str(match.get("archive_path", ""))
        if not path or any(ord(char) > 0x7f for char in path):
            return None
        key = []
        for char in path:
            code = ord(char)
            if char == "\\":
                code = 0x1e
            elif 0x41 <= code <= 0x5a:
                code += 0x20
            key.append(code)
        return tuple(key)

    keys = [native_path_key(match) for match in matches]
    if any(key is None for key in keys):
        return {
            **source_info,
            "archive_selection": "UNKNOWN_NON_ASCII_ARCHIVE_PATH",
            "archive_selection_evidence": {
                "program": "/cmbs_unpacked.exe",
                "path_compare": "FUN_00705f30 @ 0x00705F30 applies tolower per byte and maps backslash to 0x1e",
                "status": "UNKNOWN_NON_ASCII_PATH",
            },
        }

    selected = matches[max(range(len(matches)), key=lambda index: keys[index])]
    return {
        **source_info,
        "archive_selection": "CMBS_NATIVE_CASEFOLD_LEXICOGRAPHIC_MAX_FULL_ARCHIVE_PATH",
        "selected_source_match": selected,
        "archive_selection_evidence": {
            "program": "/cmbs_unpacked.exe",
            "basename_key_reader": "FUN_006950e0 @ 0x006950E0 reads name then directory; only name is stored as the lookup key",
            "duplicate_update": "FUN_00695430 @ 0x00695430 replaces when old archive path < candidate archive path",
            "path_compare": "FUN_00705f30 @ 0x00705F30 applies tolower per byte and maps backslash to 0x1e; slash is unchanged",
            "directory_enumeration": "FUN_00705120 @ 0x00705120 sorts entries before processing via FUN_00706040 @ 0x00706040",
            "status": "STATIC_NATIVE_SELECTION_RULE",
        },
    }


def _entry_payload(entry: Dict[str, Any]) -> bytes:
    """Read one exact indexed entry: a loose file or an archive TOC slice."""
    disk_path = entry.get("disk_path")
    if disk_path:
        return Path(str(disk_path)).read_bytes()
    archive_path = Path(str(entry.get("archive_path", "")))
    offset = int(entry.get("offset", -1))
    size = int(entry.get("size", 0))
    if not archive_path.is_file() or offset < 0 or size <= 0:
        raise ValueError(f"indexed asset entry is not readable: {archive_path}@{offset}+{size}")
    with archive_path.open("rb") as stream:
        stream.seek(offset)
        payload = stream.read(size)
    if len(payload) != size:
        raise ValueError(f"indexed asset entry read was truncated: {archive_path}@{offset}+{size}")
    return payload


def _host_entry_order_key(entry: Dict[str, Any]) -> str:
    if entry.get("disk_path"):
        path = str(entry.get("virtual_path", ""))
    else:
        path = str(entry.get("archive_path", "")) + "\\" + str(entry.get("virtual_path", ""))
    return path.casefold().replace("/", "\\")


def _select_host_entry(matches: List[Dict[str, Any]]) -> Tuple[Optional[Dict[str, Any]], str]:
    """Native host key precedence: loose Data file first, then one archive entry."""
    loose = [item for item in matches if item.get("disk_path")]
    archives = [item for item in matches if not item.get("disk_path")]
    if loose:
        return min(loose, key=_host_entry_order_key), "loose_file_precedence"
    if len(archives) == 1:
        return archives[0], "single_archive_entry"
    if len(archives) > 1:
        # The archive-vs-archive ordering domain is not instruction-verified for
        # member values, so this refuses to pick one instead of guessing.
        return None, "multiple_archive_candidates_unresolved"
    return None, "absent"


def target_filename_prefix(title: str) -> str:
    """The target-name namespace this manifest gives every shipped file."""
    return f"aio_{title.casefold()}_"


def _declared_self_output_paths(paths: Iterable[Path]) -> List[Path]:
    declared = []
    for path in paths:
        candidate = Path(path)
        try:
            declared.append(candidate.resolve())
        except OSError:
            declared.append(candidate.absolute())
    return declared


def self_output_reason(entry: Dict[str, Any], *, title: str,
                       declared_paths: Iterable[Path]) -> Optional[str]:
    """Why one indexed host-store entry is this toolchain's own output.

    The rules are namespace-based, never source-record or id based: this
    toolchain installs ``z_aio_*.brz`` archives, copies loose payloads under
    ``Data\\z_aio``, and names every exported file ``aio_<title>_*``.  Declared
    deployment paths are checked first so an operator can exclude any other
    install root without changing these rules.
    """
    values = [entry.get(key) for key in ("disk_path", "archive_path")]
    for base in declared_paths:
        for value in values:
            if not value:
                continue
            candidate = Path(str(value))
            try:
                candidate = candidate.resolve()
            except OSError:
                candidate = candidate.absolute()
            if candidate == base or base in candidate.parents:
                return "declared_deployment_path"
    archive_path = str(entry.get("archive_path") or "")
    if archive_path and Path(archive_path).name.casefold().startswith(AIO_ARCHIVE_PREFIX):
        return "aio_archive_namespace"
    virtual_path = str(entry.get("virtual_path") or "").replace("/", "\\")
    if virtual_path.split("\\", 1)[0].casefold() == AIO_LOOSE_INSTALL_ROOT:
        return "aio_loose_install_root"
    filename = str(entry.get("filename") or "")
    if filename.casefold().startswith(target_filename_prefix(title)):
        return "aio_target_filename_namespace"
    return None


def index_host_store(host_data: Optional[Path], *, title: str,
                     self_output_paths: Iterable[Path] = ()
                     ) -> Tuple[Dict[str, List[Dict[str, Any]]],
                                Dict[str, List[Dict[str, Any]]],
                                Dict[str, Any]]:
    """Index the host Data store by provider: real host vs. own output.

    Returns ``(host_entries, self_output_entries, provenance)``.  Both maps are
    keyed by the casefolded basename and every row carries its provider; only
    ``host_entries`` may answer a reuse question.  ``provenance`` is the bounded
    audit record written into the manifest: counts per exclusion rule, the
    excluded archive names and a capped sample of excluded entries (the full set
    can be tens of thousands of vehicle payloads).
    """
    host_entries: Dict[str, List[Dict[str, Any]]] = {}
    self_output_entries: Dict[str, List[Dict[str, Any]]] = {}
    declared = _declared_self_output_paths(self_output_paths)
    by_reason: Counter = Counter()
    excluded_archives: set = set()
    sample: List[Dict[str, Any]] = []
    host_count = 0
    root = Path(host_data) if host_data is not None else None
    if root is not None and root.exists():
        entries = list(index_loose_files(root))
        for archive_path in sorted(root.glob("*.brz"), key=lambda item: item.name.casefold()):
            archive = index_archive(archive_path)
            for entry in archive["entries"]:
                entries.append({
                    **{k: v for k, v in entry.items() if k != "filename"},
                    "filename": entry["filename"],
                    "archive": archive["archive"],
                    "archive_path": archive["archive_path"],
                    "archive_version": archive["format_version"],
                })
        for entry in entries:
            reason = self_output_reason(entry, title=title, declared_paths=declared)
            row = {**entry, "provider": "host"}
            if reason is None:
                host_count += 1
                host_entries.setdefault(str(entry["filename"]).casefold(), []).append(row)
                continue
            row["provider"] = "self_output"
            row["exclusion_reason"] = reason
            self_output_entries.setdefault(str(entry["filename"]).casefold(), []).append(row)
            by_reason[reason] += 1
            if entry.get("archive_path"):
                excluded_archives.add(Path(str(entry["archive_path"])).name)
            if len(sample) < 200:
                sample.append({
                    "filename": entry.get("filename"),
                    "virtual_path": entry.get("virtual_path"),
                    "archive_path": entry.get("archive_path"),
                    "disk_path": entry.get("disk_path"),
                    "exclusion_reason": reason,
                })
    provenance = {
        "data_root": str(root.resolve()) if root is not None and root.exists() else None,
        "providers": list(HOST_PROVIDERS),
        "reuse_evidence_rule": {
            "only_provider": "host",
            "self_output_never_reuse_evidence": True,
            "rules": [
                {"reason": "declared_deployment_path",
                 "rule": "--self-output-path names a file, directory or archive this pack deploys"},
                {"reason": "aio_archive_namespace",
                 "rule": f"archive basename starts with {AIO_ARCHIVE_PREFIX!r}"},
                {"reason": "aio_loose_install_root",
                 "rule": ("loose path's first component under Data is "
                          f"{AIO_LOOSE_INSTALL_ROOT!r}")},
                {"reason": "aio_target_filename_namespace",
                 "rule": ("basename starts with "
                          f"{target_filename_prefix(title)!r}, the manifest's own target "
                          "namespace")},
            ],
            "declared_self_output_paths": [str(path) for path in declared],
        },
        "entries_indexed": {"host": host_count,
                            "self_output_excluded": sum(by_reason.values())},
        "self_output_excluded_by_reason": dict(sorted(by_reason.items())),
        "self_output_excluded_archives": sorted(excluded_archives, key=str.casefold),
        "self_output_sample": sample,
        "self_output_sample_truncated": sum(by_reason.values()) > len(sample),
    }
    return host_entries, self_output_entries, provenance


def wav_payload_facts(payload: bytes) -> Dict[str, Any]:
    """Validate a RIFF/WAVE stream and report its format without external tools."""
    if len(payload) < 12 or payload[0:4] != b"RIFF" or payload[8:12] != b"WAVE":
        raise ValueError("sound payload is not a RIFF/WAVE stream")
    fmt = None
    data_bytes = None
    position = 12
    while position + 8 <= len(payload):
        chunk_id = payload[position:position + 4]
        chunk_size = int.from_bytes(payload[position + 4:position + 8], "little")
        body = position + 8
        if body + chunk_size > len(payload):
            raise ValueError(f"WAV chunk {chunk_id!r} is truncated")
        if chunk_id == b"fmt ":
            if chunk_size < 16:
                raise ValueError("WAV fmt chunk is shorter than 16 bytes")
            fmt = {
                "audio_format": int.from_bytes(payload[body:body + 2], "little"),
                "channels": int.from_bytes(payload[body + 2:body + 4], "little"),
                "sample_rate": int.from_bytes(payload[body + 4:body + 8], "little"),
                "byte_rate": int.from_bytes(payload[body + 8:body + 12], "little"),
                "block_align": int.from_bytes(payload[body + 12:body + 14], "little"),
                "bits_per_sample": int.from_bytes(payload[body + 14:body + 16], "little"),
            }
        elif chunk_id == b"data":
            data_bytes = chunk_size
        position = body + chunk_size + (chunk_size & 1)
    if fmt is None or data_bytes is None:
        raise ValueError("WAV stream lacks a fmt or data chunk")
    return {"container": "RIFF/WAVE", **fmt, "data_bytes": data_bytes, "file_bytes": len(payload)}


def sound_candidate_filenames(
    definition_name: str,
    source_entries: Dict[str, List[Dict[str, Any]]],
) -> Tuple[List[str], str]:
    """Reproduce the FUN_006D2BD0 candidate probe against the exact TOC index.

    The bare name is used only when it exists and "<name> 0.wav" does not.
    Otherwise consecutive decimal variants are probed from 0 and the sequence
    stops at the first missing number; gaps are never skipped.
    """
    bare = definition_name + ".wav"
    numbered_zero = definition_name + " 0.wav"
    if bare.casefold() in source_entries and numbered_zero.casefold() not in source_entries:
        return [bare], "BARE_NAME_ONLY"
    candidates: List[str] = []
    index = 0
    while f"{definition_name} {index}.wav".casefold() in source_entries:
        candidates.append(f"{definition_name} {index}.wav")
        index += 1
    return candidates, ("CONSECUTIVE_NUMBERED_FROM_ZERO" if candidates else "NONE")


def aio_sound_private_name(definition_name: str, source_id: int | None = None,
                           conflicts: Dict[str, Any] | None = None,
                           *, title: str = "cmbs") -> str:
    """Private AIO consumption name for one CMBS sound definition.

    The source definition name is kept only as the CMBS-side identity.  The
    file the target host is asked for carries an AIO prefix, so a host row or a
    third-party mod that ships the original name can neither serve nor shadow
    the CMBS audio.

    The runtime module and the shipped definitions document both refuse one
    name bound to two ids, so two source definitions that share a name cannot
    ship under the plain key.  ``conflicts`` is the requirement document's
    title-wide casefolded name -> source-id groups map; a member of a group with
    more than one id gets a deterministic ``__sd<source_id>`` suffix.  The
    grouping comes from the whole captured table, never from one run's scope, so
    a single-pack and a multi-pack install give the same id the same key.  Every
    non-conflicting definition keeps its key unchanged, and the source probe
    still uses the original name.
    """
    base = target_filename_prefix(title) + definition_name
    if source_id is None or not conflicts:
        return base
    members = conflicts.get(definition_name.casefold())
    if not members or len(members) < 2:
        return base
    return f"{base}__sd{int(source_id)}"


def _sound_row_parameters(definition: Dict[str, Any]) -> Dict[str, Any]:
    """The four raw dwords the engine reads after the 60-byte name window.

    CMBS row layout: name window +0x00..+0x3B, then +0x3C, +0x40, +0x44, +0x48,
    which the emitter consumes as its stack parameter, volume gate, XMM2 and
    XMM3.  The target host table uses the same 0x54 stride and the same offsets
    (FUN_006CA840 reads +0x3C/+0x40/+0x44/+0x48 at 0x006CADBC..0x006CADF7).

    The captured bytes are little-endian, and the runtime document's
    ParseHex32 yields a numeric dword, so the four cells are rendered twice:
    *_raw_hex keeps the untouched source byte order as evidence, *_hex32 is the
    numeric dword the receiver must reconstruct.  1000.0f is stored as
    00 00 7A 44 and therefore ships as 447a0000; shipping the byte order
    (00007a44) makes the receiver hold a denormal instead of the captured float.
    """
    raw_hex = definition.get("emitted_parameters_raw_hex")
    if not isinstance(raw_hex, str) or len(raw_hex) < 32:
        raise ValueError(
            "sound definition "
            f"{definition.get('source_resource_id')} carries no 16-byte emitted parameter block")
    raw = bytes.fromhex(raw_hex[:32])
    if len(raw) != 16:
        raise ValueError("sound definition emitted parameter block is not 16 bytes")
    fields = ("param_3c", "volume_gate", "param_44", "param_48")
    values = [struct.unpack("<I", raw[index * 4:index * 4 + 4])[0] for index in range(4)]
    floats = [struct.unpack("<f", raw[index * 4:index * 4 + 4])[0] for index in range(4)]
    parameters: Dict[str, Any] = {
        # Source byte order, unchanged: evidence for the dword rendering below.
        "raw_hex": raw.hex(),
    }
    for name, field_bytes, value, float_value in zip(fields, (raw[0:4], raw[4:8], raw[8:12],
                                                              raw[12:16]), values, floats):
        # The engine reads these four cells as a 32-bit dword and the runtime
        # document hands them to ParseHex32, which yields the numeric dword.
        # The little-endian source bytes must therefore be rendered as the
        # dword VALUE (0x447A0000 for 1000.0f), never as their byte order
        # (0x00007A44), or the receiver stores a denormal instead of the float.
        parameters[name + "_raw_hex"] = field_bytes.hex()
        parameters[name + "_hex32"] = f"{value:08x}"
        parameters[name + "_float"] = float_value
    parameters["byte_order"] = "little-endian source dword; *_hex32 is the numeric dword the runtime ParseHex32 must reproduce"
    parameters["offset_evidence"] = [
        "aio/tools/convert_cmbs_primary_resources.py#_sound_definition_requirements (name window 60, then 20 parameter bytes)",
        "/cm_unpacked.exe FUN_006D0ED0 emitter; /CM Shock Force 2.exe FUN_006C8B40 emitter reads +0x3C/+0x40/+0x44/+0x48",
    ]
    return parameters


def _sound_pack_document(section: Dict[str, Any]) -> str:
    """Render the runtime definition document the loader feeds the module.

    One line per definition in the exact order the pack ships them:
      <id>\\t<param_3c>\\t<volume_gate>\\t<param_44>\\t<param_48>\\t<name>
    with the four parameters as hex32 of the dwords the engine reads.  The id is
    the source-identity id, never a pack ordinal, so the same definition keeps
    its id in every pack and a subset pack does not renumber anything.  The
    module refuses a set that binds one id to two names or one name to two ids.
    """
    lines = [
        "# aio private sound definitions - generated by aio/tools/build_resource_manifest.py",
        "# schema: aio.sound-definitions.v1",
        "# id\tparam_3c\tvolume_gate\tparam_44\tparam_48\tname",
    ]
    seen_ids: Dict[int, str] = {}
    seen_names: Dict[str, int] = {}
    for definition in section["definitions"]:
        private_id = int(definition["private_definition_id"])
        private_name = definition["private_definition_name"]
        if private_id in seen_ids:
            raise ValueError(
                f"sound definition id {private_id} is bound to both "
                f"'{seen_ids[private_id]}' and '{private_name}'")
        if private_name in seen_names:
            raise ValueError(
                f"sound definition name '{private_name}' is bound to both "
                f"{seen_names[private_name]} and {private_id}")
        seen_ids[private_id] = private_name
        seen_names[private_name] = private_id
        parameters = definition["row_parameters"]
        if "\t" in private_name or "\n" in private_name or "\r" in private_name:
            raise ValueError(f"sound definition name is not a single tab-free field: {private_name!r}")
        lines.append("\t".join([
            str(private_id),
            parameters["param_3c_hex32"],
            parameters["volume_gate_hex32"],
            parameters["param_44_hex32"],
            parameters["param_48_hex32"],
            private_name,
        ]))
    return "\n".join(lines) + "\n"


def aio_sound_private_id(source_resource_id: int) -> int:
    """Private definition id for one CMBS sound definition.

    The id is derived from the definition's own index in the CMBS name table, so
    it is stable across packs, pack subsets and rebuilt manifests: the same
    definition always gets the same id and two definitions never collide.  Ids
    are not ordinals, so a subset pack must not renumber its definitions.
    """
    if not isinstance(source_resource_id, int):
        raise ValueError(f"sound definition source id is not an integer: {source_resource_id!r}")
    if not (AIO_SOUND_PRIVATE_SOURCE_ID_MIN <= source_resource_id <= AIO_SOUND_PRIVATE_SOURCE_ID_MAX):
        raise ValueError(
            "sound definition source id "
            f"{source_resource_id} is outside the addressable private range "
            f"{AIO_SOUND_PRIVATE_SOURCE_ID_MIN}..{AIO_SOUND_PRIVATE_SOURCE_ID_MAX}")
    return AIO_SOUND_PRIVATE_ID_BASE + source_resource_id


def _sound_key_binding(
    consumption_name: str,
    source_payload: bytes,
    source_sha256: str,
    host_entries: Dict[str, List[Dict[str, Any]]],
    self_output_entries: Dict[str, List[Dict[str, Any]]],
) -> Dict[str, Any]:
    """Resolve one exact consumption key in the indexed host store.

    The key is the basename after the last backslash, lowercased, extension
    kept; a loose Data file wins over any archive entry.  An unreadable entry is
    an error, never a silent miss.

    Only ``host`` provider rows decide reuse.  Entries this toolchain installed
    itself are reported under ``self_output_matches`` with their provider,
    exclusion reason and sha256; they never make a file unnecessary.
    """
    matches = host_entries.get(consumption_name.casefold(), [])
    candidates = []
    for match in matches:
        payload = None
        read_error = None
        try:
            payload = _entry_payload(match)
        except (OSError, ValueError) as exc:
            read_error = str(exc)
        candidates.append({
            "provider": "host",
            "filename": match.get("filename"),
            "archive": match.get("archive"),
            "archive_path": match.get("archive_path"),
            "disk_path": match.get("disk_path"),
            "virtual_path": match.get("virtual_path"),
            "offset": match.get("offset"),
            "size": match.get("size"),
            "sha256": None if payload is None else hashlib.sha256(payload).hexdigest(),
            "byte_identical": None if payload is None else payload == source_payload,
            "read_error": read_error,
        })
    self_output_matches = []
    for match in self_output_entries.get(consumption_name.casefold(), []):
        payload = None
        read_error = None
        try:
            payload = _entry_payload(match)
        except (OSError, ValueError) as exc:
            read_error = str(exc)
        self_output_matches.append({
            "provider": "self_output",
            "exclusion_reason": match.get("exclusion_reason"),
            "filename": match.get("filename"),
            "archive": match.get("archive"),
            "archive_path": match.get("archive_path"),
            "disk_path": match.get("disk_path"),
            "virtual_path": match.get("virtual_path"),
            "offset": match.get("offset"),
            "size": match.get("size"),
            "sha256": None if payload is None else hashlib.sha256(payload).hexdigest(),
            "byte_identical": None if payload is None else payload == source_payload,
            "read_error": read_error,
        })
    selected, precedence = _select_host_entry(matches)
    base = {
        "consumption_name": consumption_name,
        "source_sha256": source_sha256,
        "precedence_rule": precedence,
        "provider_counts": {"host": len(candidates),
                            "self_output": len(self_output_matches)},
        "self_output_excluded": bool(self_output_matches),
        "self_output_byte_identical": any(
            match["byte_identical"] is True for match in self_output_matches),
        "self_output_matches": self_output_matches,
        "candidates": candidates,
        "selected_entry_index": matches.index(selected) if selected is not None else None,
    }
    if selected is None:
        if matches:
            return {**base, "status": "HOST_MULTIPLE_ARCHIVE_CANDIDATES_UNRESOLVED",
                    "entry_present": True, "byte_identical": False,
                    "selected_provider": "host", "selected_entry": None,
                    "effective_playback": "unresolved"}
        return {**base, "status": "HOST_KEY_ABSENT", "entry_present": False,
                "byte_identical": False, "selected_provider": None,
                "selected_entry": None, "effective_playback": "absent"}
    selected_row = candidates[matches.index(selected)]
    if selected_row["byte_identical"] is None:
        raise ValueError(
            "host sound entry is not readable: "
            f"{selected_row.get('archive_path') or selected_row.get('disk_path')}: "
            f"{selected_row['read_error']}")
    return {
        **base,
        "status": "HOST_KEY_PRESENT",
        "entry_present": True,
        "selected_is_loose": bool(selected.get("disk_path")),
        "byte_identical": bool(selected_row["byte_identical"]),
        "selected_entry_sha256": selected_row["sha256"],
        "selected_provider": "host",
        "selected_entry": {key: selected_row.get(key) for key in
                           ("provider", "filename", "archive", "archive_path",
                            "disk_path", "virtual_path", "offset", "size",
                            "sha256", "byte_identical")},
        "effective_playback": "loose_file" if selected.get("disk_path") else "archive_entry",
    }


def _host_reuse_evidence(binding: Dict[str, Any]) -> Dict[str, Any]:
    """The exact provider/status/hash triple behind one host lookup.

    This is audit data, not a decision: the file always ships, because the loader
    refuses a registered definition that no .wav inside the pack serves.  A reader
    can still see which host entry (provider, path, sha256) carries the same
    bytes, and whether any of this toolchain's own output was involved.
    """
    selected = binding.get("selected_entry") or {}
    return {
        "decision": "ship_file",
        "reason": ("every registered private definition must be served by a .wav inside the "
                   "pack; PakLoader::LoadPrivateSoundDefinitions refuses one that is not"),
        "status": binding.get("status"),
        "provider": binding.get("selected_provider"),
        "precedence_rule": binding.get("precedence_rule"),
        "selected": ({key: selected.get(key) for key in
                      ("filename", "archive_path", "disk_path", "virtual_path",
                       "offset", "size", "sha256", "byte_identical")}
                     if selected else None),
        "host_bytes_identical": binding.get("byte_identical") is True,
        "source_sha256": binding.get("source_sha256"),
        "self_output_excluded": binding.get("self_output_excluded"),
        "self_output_byte_identical": binding.get("self_output_byte_identical"),
        "self_output_exclusion_reasons": sorted({
            str(match.get("exclusion_reason"))
            for match in binding.get("self_output_matches") or []
            if match.get("exclusion_reason")}),
    }


def _sound_requirement_document(document: Dict[str, Any]) -> Dict[str, Any]:
    """Accept the requirement section directly or inside the converter output."""
    if document.get("schema") == "aio.sound-definition-requirements.v1":
        return document
    nested = document.get("sound_definition_requirements")
    if isinstance(nested, dict):
        return nested
    raise ValueError("sound requirement document has an unexpected schema")


def build_sound_bindings(
    requirement_document: Dict[str, Any],
    source_entries: Dict[str, List[Dict[str, Any]]],
    host_entries: Dict[str, List[Dict[str, Any]]],
    self_output_entries: Dict[str, List[Dict[str, Any]]],
    export_dir: Optional[Path],
    *,
    title: str = "cmbs",
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Bind the converter's sound requirements to AIO-private consumption keys.

    The source definition name stays the CMBS-side identity.  Every shipped file
    is written under ``aio_cmbs_<definition name>[ <n>].wav`` and the runtime
    module registers the same names in the same order, so the target host asks
    for an AIO key that neither the host's own rows nor a third-party mod can
    serve or shadow.  A host entry under the original name is reported for
    context only and never used to skip the copy.

    Every bound file is declared ``pack_file_required=True``: the loader refuses a
    registered private definition that no ``.wav`` inside the pack serves, so the
    host lookup (and the previous-run archive it may find) is audit data only,
    never a reason to omit a file from this build.
    """
    if str(title).casefold() != "cmbs":
        raise ValueError(
            f"sound requirement source_table/index windows are captured for CMBS only; "
            f"refusing to bind title {title!r} with the CMBS table")
    if requirement_document.get("schema") != "aio.sound-definition-requirements.v1":
        raise ValueError("sound requirement document has an unexpected schema")
    name_conflicts = requirement_document.get("definition_name_conflicts") or {}
    if not isinstance(name_conflicts, dict):
        raise ValueError(
            "sound requirement definition_name_conflicts must be a name -> source-id map")
    table = requirement_document.get("source_table") or {}
    for key, expected in CMBS_SOUND_DEFINITION_TABLE.items():
        actual = table.get(key)
        if isinstance(expected, int):
            if actual != expected:
                raise ValueError(f"sound requirement source_table.{key} does not match the captured CMBS table")
        elif str(actual).casefold() != str(expected).casefold():
            raise ValueError(f"sound requirement source_table.{key} does not match the captured CMBS table")
    definitions = requirement_document.get("definitions")
    if not isinstance(definitions, list):
        raise ValueError("sound requirement document must carry a definitions array")

    errors: List[Dict[str, Any]] = []
    results: List[Dict[str, Any]] = []
    dependencies: List[Dict[str, Any]] = []
    export_rows: List[Dict[str, Any]] = []
    export_targets: Dict[str, Tuple[str, int, int]] = {}
    id_owner: Dict[int, Any] = {}
    ordered = sorted(
        (item for item in definitions if isinstance(item, dict)),
        key=lambda item: int(item.get("source_resource_id") or 0))
    for definition in ordered:
        resource_id = definition.get("source_resource_id")
        name = definition.get("definition_name")
        status = definition.get("status")
        if status != "SOUND_DEFINITION_NAME_RESOLVED":
            errors.append({"source_resource_id": resource_id, "definition_name": name,
                           "status": status,
                           "reason": "requirement does not resolve to a static nonlocalized sound-definition name"})
            continue
        if not isinstance(name, str) or not name:
            errors.append({"source_resource_id": resource_id, "definition_name": name,
                           "status": "MISSING_DEFINITION_NAME",
                           "reason": "resolved requirement carries no definition name"})
            continue
        safe_stem(name)
        private_name = aio_sound_private_name(
            name, int(resource_id), name_conflicts, title=title)
        safe_stem(private_name)
        if len(private_name) >= 60:
            errors.append({"source_resource_id": resource_id, "definition_name": name,
                           "status": "PRIVATE_NAME_TOO_LONG",
                           "reason": "the private consumption name does not fit the 60-byte definition name window"})
            continue
        candidates, variant_mode = sound_candidate_filenames(name, source_entries)
        if not candidates:
            errors.append({"source_resource_id": resource_id, "definition_name": name,
                           "status": "MISSING_SOURCE_SOUND_FILES",
                           "reason": "the native probe found no '<name>.wav' or '<name> <n>.wav' entry in the indexed source archives"})
            continue
        private_id = aio_sound_private_id(int(resource_id))
        previous = id_owner.get(private_id)
        if previous is not None:
            raise ValueError(
                f"sound definitions {previous} and {resource_id} both derive private id "
                f"{private_id}; the private identity is not unique")
        files: List[Dict[str, Any]] = []
        for variant_index, candidate in enumerate(candidates):
            info = apply_cmbs_archive_selection(resource_source(
                candidate, source_entries, host_entries, self_output_entries))
            if info.get("status") != "SOURCE_ARCHIVE_ENTRY":
                errors.append({"source_resource_id": resource_id, "definition_name": name,
                               "candidate": candidate, "status": "SOURCE_SOUND_ENTRY_UNRESOLVED",
                               "reason": "the probed candidate has no exact entry in the indexed source archives"})
                continue
            selection = info.get("archive_selection")
            if isinstance(selection, str) and selection.startswith("UNKNOWN_"):
                errors.append({"source_resource_id": resource_id, "definition_name": name,
                               "candidate": candidate, "status": "SOURCE_DUPLICATE_SELECTION_UNRESOLVED",
                               "reason": selection})
                continue
            selected = info["selected_source_match"]
            payload = _entry_payload(selected)
            facts = wav_payload_facts(payload)
            sha = hashlib.sha256(payload).hexdigest()
            if variant_mode == "BARE_NAME_ONLY":
                private_candidate = private_name + ".wav"
            else:
                private_candidate = f"{private_name} {variant_index}.wav"
            safe_stem(private_candidate)
            private_binding = _sound_key_binding(
                private_candidate, payload, sha, host_entries, self_output_entries)
            if private_binding["status"] == "HOST_MULTIPLE_ARCHIVE_CANDIDATES_UNRESOLVED":
                errors.append({"source_resource_id": resource_id, "definition_name": name,
                               "candidate": private_candidate, "status": private_binding["status"],
                               "reason": "more than one host archive entry matches the AIO key and their native path precedence is not instruction-verified"})
                continue
            if private_binding["entry_present"] and not private_binding["byte_identical"]:
                errors.append({"source_resource_id": resource_id, "definition_name": name,
                               "candidate": private_candidate, "status": "AIO_PRIVATE_KEY_OCCUPIED",
                               "reason": ("another file already owns the AIO private key: "
                                          f"{private_binding['effective_playback']}"),
                               "binding": private_binding})
                continue
            # Every registered private definition must be served by a .wav inside
            # the pack: PakLoader::LoadPrivateSoundDefinitions enumerates
            # assets/sounds and refuses a definition whose probe keys are absent,
            # so skipping a copy because some host file happens to carry the same
            # bytes would make the pack unloadable.  The host lookup below is
            # therefore audit information, never a reason to omit the file.
            pack_file_required = True
            # The original name is reported for context only: it shows whether a
            # host row or a third-party mod currently answers that key.  It does
            # not decide anything about playback of the CMBS definition.
            original_binding = _sound_key_binding(
                candidate, payload, sha, host_entries, self_output_entries)
            source_entry = {key: selected.get(key) for key in
                            ("filename", "archive", "archive_path", "virtual_path", "offset", "size")}
            file_row = {
                "consumption_name": private_candidate,
                "source_consumption_name": candidate,
                "variant_index": variant_index if variant_mode == "CONSECUTIVE_NUMBERED_FROM_ZERO" else None,
                "source_filename": selected["filename"],
                "source_entry": source_entry,
                "source_sha256": sha,
                "wav": facts,
                "private_key_binding": private_binding,
                "original_name_binding": original_binding,
                "pack_file_required": pack_file_required,
            }
            files.append(file_row)
            dependencies.append({
                "owner": f"sound_definition:cmbs:{resource_id}",
                "kind": "sound",
                "required": True,
                "logical_token": name,
                "private_definition_name": private_name,
                "private_definition_id": private_id,
                "consumption_name": private_candidate,
                "variant_index": file_row["variant_index"],
                "source_filename": selected["filename"],
                "source_title": title.upper(),
                "source_evidence": "VERIFIED_NATIVE_FALLBACK_PROBE_AND_EXACT_TOC_ENTRY",
                "relation": "AIO_PRIVATE_SOUND_DEFINITION_NAME_PLUS_DECIMAL_VARIANT_WAV",
                "target_filename": private_candidate,
                "target_path": f"assets/sounds/{private_candidate}",
                "pack_file_required": pack_file_required,
                "source_entry": source_entry,
                "source_sha256": sha,
                "wav": facts,
                "private_key_binding": private_binding,
                "original_name_binding": original_binding,
                "native_evidence": {
                    "program": "/cmbs_unpacked.exe",
                    "definition_table_base": CMBS_SOUND_DEFINITION_TABLE["name_base_va"],
                    "definition_id": resource_id,
                    "definition_name": name,
                    "fallback_entry": "FUN_006D2BD0 @ 0x006D2BD0",
                    "emitter_entry": "FUN_006D0ED0 @ 0x006D0ED0",
                    "extension_appender": "FUN_00696B00 @ 0x00696B00 appends '.wav' from 0x00BAA690",
                    "candidate_rule": ("bare name only when '<name>.wav' exists and '<name> 0.wav' does not; "
                                       "otherwise consecutive decimal variants from 0 stop at the first missing number"),
                    "target_host_evidence": ("/CM Shock Force 2.exe FUN_006CA840 probe, FUN_0068EE90 "
                                             "'.wav' store test, FUN_006C8B40 emitter; private ids "
                                             "dispatched by aio_sound_private.cpp"),
                },
                **{key: info.get(key) for key in
                   ("status", "evidence", "source_matches", "selected_source_match",
                    "archive_selection", "archive_selection_evidence") if key in info},
            })
            if export_dir is not None:
                target = export_dir / "assets" / "sounds" / private_candidate
                key = str(target).casefold()
                identity = (str(selected.get("archive_path")), int(selected.get("offset", -1)),
                            int(selected.get("size", -1)))
                if key in export_targets and export_targets[key] != identity:
                    raise ValueError(f"sound export target collision: {target}")
                export_targets[key] = identity
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
                if hashlib.sha256(target.read_bytes()).hexdigest() != sha:
                    raise ValueError(f"sound export write verification failed: {target}")
                export_rows.append({
                    "target_path": f"assets/sounds/{private_candidate}",
                    "private_definition_id": private_id,
                    "private_definition_name": private_name,
                    "source_entry": source_entry,
                    "source_sha256": sha,
                    "pack_file_required": pack_file_required,
                    "host_reuse_evidence": _host_reuse_evidence(private_binding),
                })
        if not files:
            errors.append({"source_resource_id": resource_id, "definition_name": name,
                           "status": "NO_BOUND_FILE",
                           "reason": "every probed variant of the definition failed to bind"})
            continue
        results.append({
            "source_resource_id": resource_id,
            "definition_name": name,
            "private_definition_name": private_name,
            "private_definition_id": private_id,
            "variant_mode": variant_mode,
            "row_parameters": _sound_row_parameters(definition),
            "referenced_by": definition.get("referenced_by") or [],
            "wrapper_branches": definition.get("wrapper_branches") or [],
            "files": files,
        })
        id_owner[private_id] = resource_id

    if errors:
        raise ValueError("sound file binding did not resolve: "
                         + json.dumps(errors, ensure_ascii=False))

    file_rows = [file for definition in results for file in definition["files"]]
    status_counts = Counter(file["private_key_binding"]["status"] for file in file_rows)
    original_counts = Counter(file["original_name_binding"]["status"] for file in file_rows)
    section: Dict[str, Any] = {
        "schema": "aio.sound-private-identity.v1",
        "source_title": title.upper(),
        "target_host": "CMSF2",
        "requirement_schema": requirement_document.get("schema"),
        "private_definition_id_base": AIO_SOUND_PRIVATE_ID_BASE,
        "private_name_prefix": target_filename_prefix(title),
        "source_table": dict(CMBS_SOUND_DEFINITION_TABLE),
        "target_table": dict(CMSF2_SOUND_DEFINITION_TABLE),
        "candidate_rule": requirement_document.get("candidate_rule"),
        "host_resolution_rule": {
            "key": "basename after the last backslash, lowercased, extension kept",
            "precedence": "a loose Data file wins over any archive entry; a single archive entry is used when no loose file exists",
            "provider_rule": (
                "only provider=host bytes are reuse evidence; rows this toolchain installed "
                "(z_aio_*.brz, Data\\z_aio loose payloads, aio_<title>_* names, declared "
                "self-output paths) are reported with their exclusion reason and sha256 and "
                "never make a shipped file unnecessary"),
            "evidence": [
                "aio/.tmp/NativeAssetReadConsume-20261110/FINDINGS.txt",
                "aio/analysis/porting_wave29_asset_host_path.md#duplicate-precedence",
            ],
        },
        "runtime_contract": {
            "module": "aio/middleware/src/aio_sound_private.cpp (aio_sound_private.h)",
            "id_assignment": (
                "private_definition_id = AIO_SOUND_PRIVATE_ID_BASE + source_resource_id; "
                "the id is a function of the CMBS definition identity, not of pack order"),
            "registration": (
                "the pack ships sound_definitions.txt (aio.sound-definitions.v1) and the loader "
                "calls LoadPrivateSoundDefinitionText / RegisterPrivateSoundDefinitions once per "
                "pack; ids are explicit, so two packs and any subset agree"),
            "subset_rule": (
                "a subset pack must ship exactly the definitions it needs, each at its own "
                "source-identity id; it must not renumber, so a name never maps to two ids and an "
                "id never maps to two names across installed packs"),
            "hook": ("/CM Shock Force 2.exe FUN_006CA840 entry; ids <= 0x4EF keep the untouched "
                     "engine body; the private domain is 0x800..0x4800"),
            "upstream_callers": [
                "FUN_006CAE60 (packet wrapper): falls back to FUN_006CA840 when FUN_007CA6D0 returns 0",
                "FUN_007CA650 (deferred 3D queue flush): replays the queued id",
                "FUN_00654940 (Packet_Sound consumer): replays the packet id at packet+12",
            ],
            "host_table_writes": "none; the 1264 authored rows and the per-id state cache are never modified",
        },
        "definitions": results,
        "zero_gate_literals": requirement_document.get("zero_gate_literals") or [],
        "summary": {
            "definitions": len(results),
            "files": len(file_rows),
            "private_definition_ids": [definition["private_definition_id"] for definition in results],
            "private_key_status_counts": dict(sorted(status_counts.items())),
            "original_name_status_counts": dict(sorted(original_counts.items())),
            "pack_files_required": sum(1 for file in file_rows if file["pack_file_required"]),
            "host_key_present_files": sum(
                1 for file in file_rows if file["private_key_binding"]["entry_present"]),
            "host_key_byte_identical_files": sum(
                1 for file in file_rows if file["private_key_binding"]["byte_identical"] is True),
            "self_output_excluded_files": sum(
                1 for file in file_rows if file["private_key_binding"]["self_output_excluded"]),
            "self_output_byte_identical_files": sum(
                1 for file in file_rows
                if file["private_key_binding"]["self_output_byte_identical"]),
            "bytes": sum(file["wav"]["file_bytes"] for file in file_rows),
        },
        "limits": [
            "Only definitions named by the converter's captured primary getter requirement are bound; other sound classes are untouched.",
            "Every shipped file uses an AIO private key; the CMBS definition name is never used as the target file name, so a host row or third-party mod that owns that name cannot serve or shadow the CMBS audio.",
            "The exact TOC entry, byte identity and WAV header are read from the indexed archives; no variant is invented when the native probe stops.",
            "The original-name lookup is reported for context only. An identical host entry shadowed by a loose file is never treated as reuse.",
            "A private key already owned by different bytes is an error, not a silent skip.",
            "Every bound file is declared pack_file_required=true: PakLoader::LoadPrivateSoundDefinitions walks assets/sounds and refuses a registered definition that no shipped .wav serves, so no host or previous-run copy can stand in for it. The host binding is audit data (provider, precedence, sha256, and any self_output_matches), never a licence to omit the file.",
            "The private id is base + source definition index, so it survives a rebuild, a subset pack and a second pack of the same title; the loader's registration must use these ids verbatim.",
            "This manifest declares sound files and the runtime definition document; copying the files into a packed archive and calling the loader registration is the pack owner's step, and the offline evidence covers the module and the host store only.",
        ],
    }
    if export_dir is not None:
        export_dir.mkdir(parents=True, exist_ok=True)
        section["export"] = {
            "directory": str(export_dir.resolve()),
            "layout": "assets/sounds/<private consumption filename>",
            "definition_document": "assets/sounds/sound_definitions.txt",
            "definition_document_path": str((export_dir / "assets" / "sounds" / "sound_definitions.txt").resolve()),
            "definition_document_schema": "aio.sound-definitions.v1",
            "definition_document_note": (
                "Not a .wav: the pack must copy this file next to the sound files and the loader must "
                "register it with LoadPrivateSoundDefinitionText; a *.wav glob alone will miss it."),
            "files": export_rows,
        }
        (export_dir / "assets" / "sounds").mkdir(parents=True, exist_ok=True)
        (export_dir / "assets" / "sounds" / "sound_definitions.txt").write_text(
            _sound_pack_document(section), encoding="utf-8", newline="\n")
        (export_dir / "sound_export.json").write_text(
            json.dumps({"schema": "aio.sound-private-identity.v1",
                        "summary": section["summary"],
                        "definitions": [
                            {"source_resource_id": definition["source_resource_id"],
                             "definition_name": definition["definition_name"],
                             "private_definition_name": definition["private_definition_name"],
                             "private_definition_id": definition["private_definition_id"],
                             "variant_mode": definition["variant_mode"],
                             "files": [file["consumption_name"] for file in definition["files"]]}
                            for definition in results],
                        "files": export_rows},
                       indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return section, dependencies


def build_manifest(
    title: str,
    db_root: Path,
    host_data: Optional[Path],
    source_archives: Iterable[Path],
    primary_resource_bindings: Optional[Path] = None,
    sound_export_dir: Optional[Path] = None,
    self_output_paths: Iterable[Path] = (),
) -> Dict[str, Any]:
    source_archives = list(source_archives)
    source_title = title.upper()
    formations = read_json(db_root / "formations" / f"{title}.json")
    vehicles = read_json(db_root / "units" / f"{title}_vehicles.json")
    names = read_json(db_root / "dictionaries" / f"{title}_names.json")
    fieldmap_path = db_root / "compat" / f"{title}_fieldmap.json"
    fieldmap = read_json(fieldmap_path) if fieldmap_path.exists() else {}
    if not isinstance(formations, list) or not isinstance(vehicles, list) or not isinstance(names, list):
        raise ValueError("formation, vehicle, and dictionary inputs must be JSON arrays")

    model_resolution = resolve_vehicle_model_bindings(title, db_root, vehicles)
    vehicles = model_resolution["model_view"]

    dictionary = {int(item["source_index"]): item for item in names if item.get("source_section") == "Name"}
    dictionary_sections = sorted({str(item.get("source_section", "UNKNOWN")) for item in names})
    record_versions = sorted({
        str(record["source_version"])
        for records in (formations, vehicles, names)
        for record in records
        if record.get("source_version") is not None
    })
    fieldmap_version_context = source_field(fieldmap, "source_title") or source_field(fieldmap, "target_host")
    fieldmap_source_version = fieldmap_version_context.get("version")

    source_indexes = [index_archive(path) for path in source_archives]
    source_entries: Dict[str, List[Dict[str, Any]]] = {}
    for archive in source_indexes:
        for entry in archive["entries"]:
            key = str(entry["filename"]).casefold()
            source_entries.setdefault(key, []).append({
                **{k: v for k, v in entry.items() if k != "filename"},
                "filename": entry["filename"],
                "archive": archive["archive"],
                "archive_path": archive["archive_path"],
                "archive_version": archive["format_version"],
            })

    host_entries, self_output_entries, host_provenance = index_host_store(
        host_data, title=title, self_output_paths=self_output_paths)

    namespaces: List[Dict[str, Any]] = []
    asset_dependencies: List[Dict[str, Any]] = []
    entities: List[Dict[str, Any]] = []

    def add_name_ref(owner: str, index: Any, role: str) -> None:
        if not isinstance(index, int):
            namespaces.append({
                "owner": owner, "role": role, "source_index": index,
                "source_key": None, "source_text": None,
                "host_index": None, "status": "MISSING_OR_UNKNOWN_SOURCE_INDEX",
                "evidence": "UNKNOWN",
            })
            return
        item = dictionary.get(index)
        namespaces.append({
            "owner": owner,
            "role": role,
            "source_index": index,
            "source_key": f"STR_{title.upper()}_NAME_{index}",
            "source_text": item.get("text") if item else None,
            "translations": item.get("translations", {}) if item else {},
            "source_ref": item.get("source_ref") if item else None,
            "host_index": None,
            "status": "SOURCE_TEXT_RESOLVED_HOST_MAPPING_UNKNOWN" if item else "SOURCE_INDEX_MISSING",
            "evidence": evidence(item) if item else "UNKNOWN",
        })

    for formation in formations:
        fid = formation.get("id")
        owner = f"formation:{title}:{fid}"
        name_ref = source_field(formation, "name_ref")
        for key in ("prefix_idx", "suffix_idx"):
            add_name_ref(owner, name_ref.get(key), f"formation_{key.removesuffix('_idx')}")
        year = source_field(formation, "year")
        year_value = {k: year.get(k) for k in ("start_month", "start_year", "end_month", "end_year", "evidence", "necessity", "source_ref", "source_words", "source_word_semantics", "adaptation") if k in year}
        ratio = source_field(formation, "native_ratio")
        ratio_value = {k: ratio.get(k) for k in ("value", "evidence", "necessity", "source_ref") if k in ratio} or None
        entities.append({
            "id": owner,
            "kind": "formation",
            "source_title": source_title,
            "source_id": fid,
            "source_token": source_field(formation, "token").get("value"),
            "display_name": name_ref.get("full_name"),
            "name_ref": {"prefix_idx": name_ref.get("prefix_idx"), "suffix_idx": name_ref.get("suffix_idx")},
            "native_ratio": ratio_value,
            "service_period": year_value or None,
            "service_period_status": evidence(year) if year else "UNKNOWN",
            "nation": {"source_value": source_field(formation, "side_code").get("value"), "source_ref": source_field(formation, "side_code").get("source_ref"), "text_ref": None, "status": "UNKNOWN_NO_NATION_DICTIONARY"},
        })
        asset_dependencies.append({
            "owner": owner, "kind": "formation_icon", "required": None,
            "source_filename": None, "target_filename": None,
            "status": "UNKNOWN_NO_ICON_REFERENCE_FIELD_OR_UI_ASSET_INDEX",
            "evidence": "UNKNOWN",
        })

    for vehicle in vehicles:
        vid = vehicle.get("id")
        owner = f"vehicle:{title}:{vid}"
        token_obj = source_field(vehicle, "token")
        token = str(token_obj.get("value", "")).strip()
        names_obj = source_field(vehicle, "name_strings")
        for key in ("model_name_id", "family_name_id", "qualifier_id", "category_full_id", "category_short_id"):
            if key in names_obj:
                add_name_ref(owner, names_obj.get(key), key.removesuffix("_id"))
        year = source_field(vehicle, "year_range")
        faction = source_field(vehicle, "faction_id")
        entities.append({
            "id": owner,
            "kind": "vehicle",
            "source_title": source_title,
            "source_id": vid,
            "source_token": token or None,
            "model_binding": source_field(vehicle, "vehicle_model_binding") or None,
            "display_name": names_obj.get("display_name"),
            "name_indices": {k: names_obj.get(k) for k in ("model_name_id", "family_name_id", "qualifier_id", "category_full_id", "category_short_id")},
            "service_period": {k: year.get(k) for k in ("start_month", "start_year", "end_month", "end_year", "evidence", "necessity", "source_ref") if k in year} or None,
            "service_period_status": evidence(year) if year else "UNKNOWN",
            "nation": {
                "source_value": faction.get("value"),
                "source_label": faction.get("faction_name"),
                "evidence": evidence(faction) if faction else "UNKNOWN",
                "source_ref": faction.get("source_ref"),
                "text_ref": None,
                "status": "SOURCE_LABEL_PRESENT_HOST_MAPPING_UNKNOWN" if faction.get("faction_name") else "UNKNOWN_NO_NATION_DICTIONARY",
            },
        })
        if not token:
            asset_dependencies.append({
                "owner": owner, "kind": "model", "required": True,
                "logical_token": None, "required_filename": None,
                "status": "MISSING_SOURCE_MODEL_TOKEN", "evidence": "UNKNOWN",
            })
            continue
        safe_stem(token)
        # The exact entries this owner declared, in row order: the base token
        # model and every -lod-N row that resolved.  They seed the material
        # closure below, so a model name is never re-derived from a stem.
        selected_models: List[Dict[str, Any]] = []
        base_model_resolved = False
        cmbs_material_closure = False
        for ext, required, relation in (
            (".mdr", True, "TOKEN_TO_MODEL_NAME_FROM_VEHICLE_SCHEMA"),
            (".mds", False, "SAME_STEM_CANDIDATE_ONLY"),
            (".ani", False, "SAME_STEM_CANDIDATE_ONLY"),
            (".bmp", False, "SAME_STEM_CANDIDATE_ONLY"),
            (".wav", False, "SAME_STEM_CANDIDATE_ONLY"),
        ):
            if ext == ".bmp" and title == "cmbs":
                # A CMBS model's bitmap requests come from its parsed
                # rigid.string_1 values (below); "<token>.bmp" is not one of
                # them unless a payload serializes that exact name.
                continue
            source_name = token + ext
            source_info = resource_source(source_name, source_entries, host_entries, self_output_entries)
            if title == "cmbs" and ext == ".mdr":
                source_info = apply_cmbs_archive_selection(source_info)
                if source_info.get("selected_source_match"):
                    selected_models.append(source_info["selected_source_match"])
                    base_model_resolved = True
            target_name = f"aio_{title}_{token}{ext}"
            asset_dependencies.append({
                "owner": owner,
                "kind": "model" if ext == ".mdr" else {".mds": "skin", ".ani": "animation", ".bmp": "texture", ".wav": "sound"}[ext],
                "required": required,
                "logical_token": token,
                "source_filename": source_name,
                "source_title": source_title,
                "source_evidence": evidence(token_obj),
                "model_binding": source_field(vehicle, "vehicle_model_binding") or None,
                "relation": relation,
                "target_filename": target_name,
                "target_path": f"assets/{'models' if ext == '.mdr' else 'skins' if ext in ('.mds', '.ani') else 'textures' if ext == '.bmp' else 'sounds'}/{target_name}",
                **source_info,
            })
        if title == "cmbs":
            # The CMBS program uses the vehicle token for its native model path:
            # FUN_0076e9a0 checks token, token-lod-N, then FUN_006406b0 loads it;
            # FUN_00693390 appends the literal .mdr extension. Only emit LODs
            # that resolve to an exact indexed BRZ entry; absent candidates are
            # not blockers because the native path checks existence first.
            for lod in range(1, 6):
                source_name = f"{token}-lod-{lod}.mdr"
                source_info = resource_source(source_name, source_entries, host_entries, self_output_entries)
                source_info = apply_cmbs_archive_selection(source_info)
                if source_info["status"] != "SOURCE_ARCHIVE_ENTRY":
                    continue
                selected_models.append(source_info["selected_source_match"])
                asset_dependencies.append({
                    "owner": owner,
                    "kind": "model_lod",
                    "required": False,
                    "logical_token": token,
                    "runtime_lod_index": lod,
                    "source_filename": source_name,
                    "source_title": source_title,
                    "source_evidence": evidence(token_obj),
                    "relation": "CMBS_NATIVE_TOKEN_LOD_SUFFIX_AND_MDR_EXTENSION",
                    "runtime_load_if_present": True,
                    "target_filename": f"aio_{title}_{source_name}",
                    "target_path": f"assets/models/aio_{title}_{source_name}",
                    "native_evidence": {
                        "program": "/cmbs_unpacked.exe",
                        "token_record_base": "0x00C4F020 + vehicle_id * 0x26A8",
                        "token_field_offset": "0x255A",
                        "lod_builder": "FUN_0076e9a0 @ 0x0076E9A0",
                        "lod_suffix_string": {"address": "0x00B5E6C4", "value": "-lod-"},
                        "existence_check": "FUN_00696640 @ 0x00696640",
                        "load_entry": "FUN_006406b0 @ 0x006406B0",
                        "mdr_extension": {"address": "0x00BAA6B8", "value": ".mdr", "consumer": "FUN_00693390 @ 0x00693390"},
                        "resource_open_and_reader": [
                            "FUN_006938b0 @ 0x006938B0",
                            "FUN_0061ba80 @ 0x0061BA80 (virtual slot +0x54)",
                        ],
                        "lod_slots": "FUN_0076e9a0's assembly advances the destination by 0x98 bytes and stops at 0x390: six 0x98-byte slots total, slot 0 is the base token and suffix slots are 1..5; each candidate is conditionally loaded when found.",
                    },
                    **source_info,
                })
        if title == "cmbs" and selected_models:
            # Material closure from the entries this owner declared.  Only the
            # base token model and the -lod-N rows that resolved to an exact
            # archive entry are parsed; their serialized rigid.string_1 values
            # are the bitmap requests, so no texture name is guessed from the
            # vehicle token, a stem or a similar catalog name.
            model_matches = list(selected_models)
            parsed_models = []
            parse_failures: List[Dict[str, Any]] = []
            by_name: Dict[str, Dict[str, Any]] = {}
            for selected_model in model_matches:
                try:
                    model_report = parse_selected_cmbs_mdr(selected_model, source_archives)
                except ValueError as exc:
                    # A payload that does not parse to EOF leaves its material
                    # requests unknown; publish that gap instead of a file name.
                    failure = {
                        "owner": owner, "kind": "texture_material_parse", "required": None,
                        "source_filename": selected_model.get("filename"),
                        "target_filename": None,
                        "status": "MDR_STRUCTURAL_PARSE_FAILED",
                        "evidence": "UNKNOWN",
                        "reason": str(exc),
                        "scope": (
                            "no texture dependency is declared for this model: its exact archive "
                            "entry did not parse to EOF, so its material requests are unknown and "
                            "no filename guess stands in for them"),
                    }
                    parse_failures.append(failure)
                    asset_dependencies.append(failure)
                    continue
                parsed_models.append({
                    "filename": selected_model["filename"],
                    "archive_path": selected_model["archive_path"],
                    "virtual_path": selected_model["virtual_path"],
                    "offset": selected_model["offset"],
                    "size": selected_model["size"],
                    "structural_parse": {
                        "profile": model_report.get("format_profile"),
                        "compatibility_status": model_report.get("compatibility_status"),
                        "payload_size": model_report.get("payload_size"),
                        "outer_record_count": model_report.get("outer_record_count"),
                        "parsed_string_field_count": len(model_report.get("native_string_fields", [])),
                        "consumed_through_offset": model_report["read_trace"][-1]["end_offset"],
                    },
                })
                for item in model_report.get("native_string_fields", []):
                    field_path = str(item.get("field_path", ""))
                    value = str(item.get("native_value_display", ""))
                    if not re.fullmatch(r"record\[\d+\]\.rigid\.string_1", field_path) or not value:
                        continue
                    # The serialized value is the byte-faithful request.  A token
                    # that cannot become a target name is kept as-is and its
                    # exact lookup is published below, never renamed or skipped.
                    entry = by_name.setdefault(value, {"source_mdr_fields": [], "source_models": []})
                    entry["source_mdr_fields"].append({
                        "model_filename": selected_model["filename"],
                        "field_path": field_path,
                        "length_prefix_offset": item.get("length_prefix_offset"),
                        "stream_bytes_offset": item.get("stream_bytes_offset"),
                        "declared_byte_length": item.get("declared_byte_length"),
                    })
                    if selected_model["filename"] not in entry["source_models"]:
                        entry["source_models"].append(selected_model["filename"])
            # The basis records which declared entries seeded the parse.
            # Completeness is decided only after every serialized material has
            # been resolved against its exact index-0 source entries: a model
            # whose payload did not parse, a base model that never resolved, or
            # any required material without a source entry/target keeps the
            # owner's closure incomplete, so its UNKNOWN texture_set row stays.
            closure_basis = ("BASE_AND_LOD_SELECTED_ENTRIES" if base_model_resolved
                             else "LOD_ONLY_SELECTED_ENTRIES_BASE_MODEL_UNRESOLVED")
            if not by_name and not parse_failures:
                # Parsed to EOF with no serialized material field is a source
                # fact, not a licence to name a bitmap after the vehicle token.
                asset_dependencies.append({
                    "owner": owner, "kind": "texture_candidate_scan", "required": None,
                    "status": "NO_RIGID_STRING_1_MATERIAL_IN_SELECTED_MDRS",
                    "evidence": "UNKNOWN",
                    "closure_basis": closure_basis,
                    "owner_closure_status": "INCOMPLETE_SELECTED_MDR_SET",
                    "material_count": 0,
                    "source_model_filenames": [selected["filename"] for selected in model_matches],
                    "scope": (
                        "the selected base/LOD payloads parsed to EOF but serialized no "
                        "rigid.string_1 material field, so no texture request is known"),
                })

            native_evidence = {
                "program": "/cmbs_unpacked.exe",
                "source_models": parsed_models,
                "field_reader": "FUN_0061BA80 @ 0x0061BA80 reads the string at object +0x2d0; the builder reads this exact selected BRZ entry and the explicit structural profile consumes it to EOF.",
                "field_consumer": "FUN_00640CB0 @ 0x00640CB0 passes loaded object +0x2d0 to FUN_00640A70 @ 0x00640A70, which copies the string and checks base/numbered bitmap candidates through FUN_006409A0 @ 0x006409A0.",
                "extension_check": "FUN_006964A0 @ 0x006964A0 appends DAT_00BA8828 bytes 2e 62 6d 70 ('.bmp') before archive-index lookup.",
                "texture_load": "FUN_00611860 @ 0x00611860 conditionally probes literal '_specular map' and '_normal map' companions (spaces confirmed by exact BA87E0/BA87EC bytes), then unconditionally calls FUN_006925D0 @ 0x006925D0 for the base; archive opening follows FUN_0060EB30/FUN_00695540.",
                "numbered_candidates": "At index 0, FUN_006409A0 tests base.bmp first and tests base 1.bmp only when base.bmp is absent; subsequent names append space (FUN_00462150(0x20)) then decimal index+1. With base.bmp present, later candidates begin at base 2.bmp. Dynamic cap and runtime tag context remain unknown.",
                "dynamic_cap": "UNKNOWN at runtime; FUN_00640A70 consults the DAT_00D7C460-gated FUN_00644D90 slot before continuing candidates.",
                "tag_context": "UNKNOWN; FUN_00695A20 participates in archive lookup context, but this manifest does not infer runtime tag/skin selection.",
                "optional_suffixes": ["_specular map", "_normal map"],
                "scope": "Limited to the exact selected base and -lod-N MDR entries this vehicle declares, each parsed to EOF with the explicit structural profile; a payload that does not parse is published as a texture_material_parse gap, and nothing here asserts general CMBS MDR compatibility.",
            }
            material_rows: List[Dict[str, Any]] = []
            material_unresolved: List[str] = []
            for material_name, material_info in sorted(by_name.items(), key=lambda entry: entry[0].casefold()):
                # Native index 0 tests base.bmp and then base 1.bmp only when
                # the first is absent (FUN_006409A0 @0x006409A0).  Both are
                # exact requests: a fallback keeps its own name, and neither
                # the vehicle token nor a catalog stem can stand in for them.
                index_0_requests = [material_name + ".bmp", material_name + " 1.bmp"]
                source_name = index_0_requests[0]
                source_info = apply_cmbs_archive_selection(resource_source(source_name, source_entries, host_entries, self_output_entries))
                if not source_info.get("selected_source_match"):
                    alternative = index_0_requests[1]
                    alternative_info = apply_cmbs_archive_selection(resource_source(alternative, source_entries, host_entries, self_output_entries))
                    if alternative_info.get("selected_source_match"):
                        source_name, source_info = alternative, alternative_info
                index_0_resolved = bool(source_info.get("selected_source_match"))
                target_name_status = "NAMESPACED_TARGET"
                target_filename = (f"aio_{title}_{material_name}.bmp"
                                   if index_0_resolved else None)
                if index_0_resolved and source_name != index_0_requests[0]:
                    # The host requests the namespaced token first, so a
                    # material served only by its exact " 1.bmp" candidate is
                    # shipped under that candidate's own namespaced name.
                    target_filename = f"aio_{title}_{source_name}"
                    target_name_status = "NATIVE_INDEX_0_FALLBACK_NAME"
                elif not index_0_resolved:
                    # No source entry exists for either exact index-0 name, so
                    # there is no file to name: the row states the missing
                    # requirement (status from resource_source) instead of
                    # offering a target a pack could mistake for shippable.
                    target_filename = None
                    target_name_status = "NO_SOURCE_ENTRY_FOR_EXACT_REQUEST"
                else:
                    try:
                        safe_stem(source_name)
                    except ValueError:
                        target_filename = None
                        target_name_status = "UNSAFE_SOURCE_TOKEN_NO_TARGET_NAME"
                row = {
                    "owner": owner,
                    "kind": "texture",
                    # The serialized material value is a declared requirement of
                    # this model.  A row without an exact source entry therefore
                    # stays required and unresolved (the existing
                    # DECLARED_REQUIRED_UNRESOLVED contract downstream), never a
                    # writable candidate.
                    "required": True,
                    "logical_token": material_name,
                    "source_filename": source_name,
                    "source_title": source_title,
                    "relation": "MDR_STRING_1_TO_NATIVE_BASE_BITMAP_LOOKUP",
                    "runtime_load": "FUN_00611860 always submits the selected base bitmap to FUN_006925D0",
                    "native_index_0_requests": index_0_requests,
                    "index_0_resolved": index_0_resolved,
                    "target_name_status": target_name_status,
                    "source_mdr_fields": material_info["source_mdr_fields"],
                    "source_model_filenames": material_info["source_models"],
                    "target_filename": target_filename,
                    "target_path": (f"assets/textures/{target_filename}"
                                    if target_filename is not None else None),
                    "native_evidence": native_evidence,
                    **source_info,
                }
                asset_dependencies.append(row)
                material_rows.append(row)
                if not index_0_resolved or target_filename is None:
                    # Either no exact source entry exists for the serialized
                    # request, or the hit has no usable target name: the owner's
                    # resource closure cannot be complete.
                    material_unresolved.append(material_name)
            # Only a closure in which every serialized material resolved to an
            # exact source entry with a usable target name counts as complete.
            # Anything unresolved keeps this owner's texture_set row at UNKNOWN
            # and marks every published material row as part of a partial set.
            closure_complete = (bool(by_name) and not parse_failures and base_model_resolved
                                and not material_unresolved)
            cmbs_material_closure = closure_complete
            owner_closure_status = ("COMPLETE_FROM_SELECTED_MDR_SET" if closure_complete
                                    else "INCOMPLETE_SELECTED_MDR_SET")
            for row in material_rows:
                row["closure_basis"] = closure_basis
                row["owner_closure_status"] = owner_closure_status
            for failure in parse_failures:
                failure["closure_basis"] = closure_basis
                failure["owner_closure_status"] = owner_closure_status
            reachable_optional_names = []
            unsafe_optional_names: List[str] = []
            for material_name in by_name:
                for suffix in ("_specular map", "_normal map"):
                    candidate = material_name + suffix + ".bmp"
                    info = resource_source(candidate, source_entries, host_entries, self_output_entries)
                    if info.get("status") != "SOURCE_ARCHIVE_ENTRY":
                        continue
                    try:
                        safe_stem(candidate)
                    except ValueError:
                        # The bytes exist but the name cannot be a Windows
                        # target; record the name and ship no alias for it.
                        unsafe_optional_names.append(candidate)
                        continue
                    reachable_optional_names.append(candidate)
                # FUN_00640A70 @0x00640A70 reaches numbered probes only after
                # index 0 resolved; a failed index 0 ends the candidate chain,
                # so base 2.bmp is never probed behind an absent base/base 1.
                index_0 = resource_source(material_name + ".bmp", source_entries, host_entries, self_output_entries)
                if index_0.get("status") != "SOURCE_ARCHIVE_ENTRY":
                    index_0 = resource_source(material_name + " 1.bmp", source_entries, host_entries, self_output_entries)
                if index_0.get("status") != "SOURCE_ARCHIVE_ENTRY":
                    continue
                next_number = 2
                while True:
                    candidate = f"{material_name} {next_number}.bmp"
                    info = resource_source(candidate, source_entries, host_entries, self_output_entries)
                    if info.get("status") != "SOURCE_ARCHIVE_ENTRY":
                        break
                    try:
                        safe_stem(candidate)
                    except ValueError:
                        unsafe_optional_names.append(candidate)
                        next_number += 1
                        continue
                    reachable_optional_names.append(candidate)
                    next_number += 1
            for candidate in sorted(set(reachable_optional_names), key=str.casefold):
                info = apply_cmbs_archive_selection(resource_source(candidate, source_entries, host_entries, self_output_entries))
                asset_dependencies.append({
                    "owner": owner,
                    "kind": "texture",
                    "required": False,
                    "source_filename": candidate,
                    "source_title": source_title,
                    "relation": "CMBS_NATIVE_OPTIONAL_BITMAP_VARIANT_OR_COMPANION",
                    "runtime_load_if_present": True,
                    "target_filename": f"aio_{title}_{candidate}",
                    "target_path": f"assets/textures/aio_{title}_{candidate}",
                    "native_evidence": native_evidence,
                    **info,
                })
            asset_dependencies.append({
                "owner": owner,
                "kind": "texture_candidate_scan",
                "required": False,
                "status": "NO_REACHABLE_NUMBERED_OR_OPTIONAL_COMPANION_HITS_IN_INDEXED_SOURCE" if not reachable_optional_names else "REACHABLE_OPTIONAL_CANDIDATES_RESOLVED",
                "evidence": "VERIFIED_NATIVE_CANDIDATE_RULE_AND_EXACT_TOC_LOOKUP",
                "candidate_families": ["base <decimal>.bmp", "base_specular map.bmp", "base_normal map.bmp"],
                "material_count": len(by_name),
                "parsed_model_count": len(parsed_models),
                "closure_basis": closure_basis,
                "owner_closure_status": owner_closure_status,
                "unresolved_materials": list(material_unresolved),
                "observed_reachable_source_entries": sorted(set(reachable_optional_names), key=str.casefold),
                # Optional entries that exist in the source but whose name cannot
                # become a target: published here so they are never silently
                # dropped, and no alias is written for them.
                "unsafe_named_source_entries": sorted(set(unsafe_optional_names), key=str.casefold),
                "base1_rule": "When base.bmp exists, index 0 returns it before testing base 1.bmp; later indices test base 2.bmp, base 3.bmp, and so on. FUN_006409A0 calls the append-character helper FUN_00462150(0x20) before appending the decimal number; the space is significant.",
                "native_evidence": native_evidence,
            })
        # Parser-backed references are intentionally not claimed for these file types.
        for kind, ext in (("texture_set", ".bmp"), ("icon", ".bmp"), ("audio_set", ".wav")):
            if kind == "texture_set" and title == "cmbs" and cmbs_material_closure:
                continue
            asset_dependencies.append({
                "owner": owner, "kind": kind, "required": None,
                "source_filename": None, "target_filename": None,
                "status": "UNKNOWN_NO_VERIFIED_MDR_OR_UI_REFERENCE_PARSER",
                "evidence": "UNKNOWN", "possible_extension": ext,
            })

    sound_binding = None
    if primary_resource_bindings is not None:
        if title != "cmbs":
            raise ValueError("sound requirement bindings are defined only for the CMBS source title")
        sound_binding, sound_dependencies = build_sound_bindings(
            _sound_requirement_document(read_json(primary_resource_bindings)),
            source_entries, host_entries, self_output_entries, sound_export_dir,
            title=title)
        asset_dependencies.extend(sound_dependencies)
    elif sound_export_dir is not None:
        raise ValueError("--sound-export-dir requires --primary-resource-bindings")

    manifest = {
        "schema": "cmx2-aio-resource-manifest/v1",
        "source_title": source_title,
        "target_host": "CMSF2",
        "inputs": {
            "formations": str((db_root / "formations" / f"{title}.json").resolve()),
            "vehicles": str((db_root / "units" / f"{title}_vehicles.json").resolve()),
            "dictionary": str((db_root / "dictionaries" / f"{title}_names.json").resolve()),
            "dictionary_sections_present": dictionary_sections,
            "nation_dictionary_present": "Nation" in dictionary_sections,
        },
        "source_context": {
            "source_versions": record_versions,
            "record_version_evidence": "NORMALIZED_RECORD_METADATA",
            "compat_fieldmap_source_version": fieldmap_source_version,
            "compat_fieldmap": str(fieldmap_path.resolve()) if fieldmap else None,
            "vehicle_model_bindings": model_resolution["binding_status"],
            "dlc": None,
            "dlc_status": "UNKNOWN_NO_RECORD_TO_DLC_ASSOCIATION_IN_NORMALIZED_INPUTS",
        },
        "namespace": {
            "asset_prefix": f"aio_{title}_",
            "dictionary_key_prefix": f"STR_{title.upper()}_NAME_",
            "host_dictionary_index_mapping": "UNKNOWN; indices are not reused across titles by this manifest",
        },
        "archives_indexed": [{k: v for k, v in item.items() if k != "entries"} for item in source_indexes],
        "host_store": host_provenance,
        "entities": entities,
        "dictionary_namespaces": namespaces,
        "asset_dependencies": asset_dependencies,
        "unresolved": {
            "nation_names": "No Nation section is present in the loaded dictionary dataset; raw faction/side values are preserved.",
            "MDR_internal_references": "For every CMBS vehicle, each declared base/LOD MDR entry that resolved is read from its exact indexed BRZ payload, parsed to EOF with the explicit structural profile, and its +0x2d0 rigid.string_1 values are connected to the native .bmp material path with exact archive matches; a payload that does not parse to EOF is published as a texture_material_parse gap and no filename stands in for its unknown requests. This does not claim general cross-title MDR compatibility. CMBS vehicle token and token-lod-N .mdr filenames are emitted separately only where native lookup and exact indexed BRZ entries support them; duplicate basenames retain matches and use the recovered native archive-path selection rule.",
            "CMBS_MDR_material_parse": "Generated directly in memory from each selected source archive_path/offset/size of the vehicle's declared base and present LOD1-5 entries; no external report is an input authority. A selected MDR entry that does not parse to EOF is published per owner as a texture_material_parse gap, not as a texture guess.",
            "host_mapping": "Source dictionary text is retained, but host display-string matching/index allocation is not inferred.",
        },
    }
    if primary_resource_bindings is not None:
        manifest["inputs"]["primary_resource_bindings"] = str(primary_resource_bindings.resolve())
        manifest["sound_binding"] = sound_binding
    return manifest


def build_sound_manifest(
    title: str,
    host_data: Optional[Path],
    source_archives: Iterable[Path],
    primary_resource_bindings: Path,
    sound_export_dir: Optional[Path] = None,
    self_output_paths: Iterable[Path] = (),
) -> Dict[str, Any]:
    """Bind the sound-definition requirements and export them, nothing else.

    The full manifest also resolves every formation/vehicle model and texture;
    a run that only needs its private sound identity must not be blocked by an
    unrelated model archive, and must not re-derive the whole title.  This mode
    indexes the same confirmed source archives and the same host store as the
    full manifest, so the private-key binding, the provider split (host versus
    this toolchain's own output) and the duplicate-selection rule are identical.
    """
    if title != "cmbs":
        raise ValueError("sound requirement bindings are defined only for the CMBS source title")
    source_indexes = [index_archive(path) for path in source_archives]
    source_entries: Dict[str, List[Dict[str, Any]]] = {}
    for archive in source_indexes:
        for entry in archive["entries"]:
            key = str(entry["filename"]).casefold()
            source_entries.setdefault(key, []).append({
                **{k: v for k, v in entry.items() if k != "filename"},
                "filename": entry["filename"],
                "archive": archive["archive"],
                "archive_path": archive["archive_path"],
                "archive_version": archive["format_version"],
            })
    host_entries, self_output_entries, host_provenance = index_host_store(
        host_data, title=title, self_output_paths=self_output_paths)
    sound_binding, sound_dependencies = build_sound_bindings(
        _sound_requirement_document(read_json(primary_resource_bindings)),
        source_entries, host_entries, self_output_entries, sound_export_dir,
        title=title)
    return {
        "schema": "cmx2-aio-resource-manifest/v1",
        "source_title": title.upper(),
        "target_host": "CMSF2",
        "scope": "sound_definitions_only",
        "inputs": {"primary_resource_bindings": str(Path(primary_resource_bindings).resolve()),
                   "host_data": str(Path(host_data).resolve()) if host_data else None},
        "archives_indexed": [{k: v for k, v in item.items() if k != "entries"}
                             for item in source_indexes],
        "host_store": host_provenance,
        "sound_binding": sound_binding,
        "asset_dependencies": sound_dependencies,
        "unresolved": {},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--title", choices=TITLES, required=True)
    parser.add_argument("--db-root", type=Path, default=TOOLS_DIR.parent / "db")
    parser.add_argument("--host-data", type=Path, default=REPO_ROOT / "Data")
    parser.add_argument("--source-archive", type=Path, action="append", default=[], help="Source-title BRZ archive; repeat as needed")
    parser.add_argument("--primary-resource-bindings", type=Path, default=None,
                        help="convert_cmbs_primary_resources.py output carrying sound_definition_requirements")
    parser.add_argument("--sound-export-dir", type=Path, default=None,
                        help="Write each bound source .wav as assets/sounds/<consumption name> plus sound_export.json")
    parser.add_argument("--sound-export-only", action="store_true",
                        help="Bind and export the sound definitions only; no formation/vehicle "
                             "model or dictionary resolution (needs --primary-resource-bindings)")
    parser.add_argument("--self-output-path", type=Path, action="append", default=[],
                        help="Additional file, directory or archive this pack deploys; anything "
                             "under it is excluded from host reuse evidence (the z_aio_*, "
                             "Data\\z_aio and aio_<title>_* namespaces are always excluded)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    if args.title.casefold() != "cmbs":
        raise SystemExit(
            f"build_resource_manifest source tables/MDR profiles are captured for CMBS only; "
            f"refusing --title {args.title!r} (no pseudo-success with the CMBS table)")
    if args.sound_export_only:
        if args.primary_resource_bindings is None:
            raise SystemExit("--sound-export-only needs --primary-resource-bindings")
        manifest = build_sound_manifest(args.title, args.host_data, args.source_archive,
                                        args.primary_resource_bindings, args.sound_export_dir,
                                        args.self_output_path)
    else:
        manifest = build_manifest(args.title, args.db_root, args.host_data, args.source_archive,
                                  args.primary_resource_bindings, args.sound_export_dir,
                                  args.self_output_path)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(manifest, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    counts = Counter(item["status"] for item in manifest["asset_dependencies"])
    if args.sound_export_only:
        print(f"Wrote {args.output}: sound definitions={len(manifest['sound_binding']['definitions'])}, "
              f"sound assets={len(manifest['asset_dependencies'])}, statuses={dict(counts)}")
        return 0
    print(f"Wrote {args.output}: entities={len(manifest['entities'])}, assets={len(manifest['asset_dependencies'])}, statuses={dict(counts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
