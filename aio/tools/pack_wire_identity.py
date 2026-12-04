#!/usr/bin/env python3
"""Permanent multi-pack wire identity ledger for all 7 persisted table domains.

Manages collision-free, monotonically non-reusable wire tokens / persistent keys
across packs (including uninstalled packs marked ``retired``) stored inside
``mods/aio_packs.json#/wire_identity_ledger`` or a standalone registry JSON.

Domains (matching CM Shock Force 2.exe v2.13 tables):
  - ``formation``        : +0x04 u16 host_token           [632, 65535]
  - ``vehicle``          : +0x04 u32/i16 persistent_token [16384, 32767]
  - ``pool``             : +0x04 u32/i16 persistent_token [16384, 32767]
  - ``squad``            : +0x04 u16 token                [16384, 32767]
  - ``crew_template``    : +0x00 u16 token                [16384, 32767]
  - ``crew_definition``  : +0x04 u32/u16 token            [16384, 32767]
  - ``appearance``       : +0x04 u32/i16 persistent_key   [16384, 32767] (!= 0x8000)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
import struct
import sys
import tempfile
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_HOST_EXE = ROOT / "CM Shock Force 2.exe"
DEFAULT_REGISTRY_PATH = ROOT / "mods" / "aio_packs.json"
LEDGER_SCHEMA = "aio.wire-identity-ledger.v1"

APPEARANCE_HOLE_KEY = 0x8000
NATIVE_FORMATION_RESERVED_BANDS: Tuple[Tuple[int, int], ...] = ((1, 631),)


@dataclass(frozen=True)
class DomainSpec:
    name: str
    min_token: int
    max_token: int
    default_start: int
    native_rva: int
    native_stride: int
    native_count: int
    native_token_offset: int
    native_token_bytes: int
    native_include_zero: bool


DOMAIN_SPECS: Dict[str, DomainSpec] = {
    "formation": DomainSpec(
        name="formation",
        min_token=632,
        max_token=65535,
        default_start=40000,
        native_rva=0x00815B30,
        native_stride=0x180,
        native_count=629,
        native_token_offset=0x04,
        native_token_bytes=2,
        native_include_zero=False,
    ),
    "vehicle": DomainSpec(
        name="vehicle",
        min_token=16384,
        max_token=32767,
        default_start=16384,
        native_rva=0x00863610,
        native_stride=0x24F8,
        native_count=180,
        native_token_offset=0x04,
        native_token_bytes=4,
        native_include_zero=False,
    ),
    "pool": DomainSpec(
        name="pool",
        min_token=16384,
        max_token=32767,
        default_start=16384,
        native_rva=0x006E0770,
        native_stride=0xD0,
        native_count=120,
        native_token_offset=0x04,
        native_token_bytes=4,
        native_include_zero=False,
    ),
    "squad": DomainSpec(
        name="squad",
        min_token=16384,
        max_token=32767,
        default_start=16384,
        native_rva=0x007729D0,
        native_stride=0x28,
        native_count=125,
        native_token_offset=0x04,
        native_token_bytes=2,
        native_include_zero=False,
    ),
    "crew_template": DomainSpec(
        name="crew_template",
        min_token=16384,
        max_token=32767,
        default_start=16384,
        native_rva=0x0077C724,
        native_stride=0x54,
        native_count=749,
        native_token_offset=0x00,
        native_token_bytes=2,
        native_include_zero=False,
    ),
    "crew_definition": DomainSpec(
        name="crew_definition",
        min_token=16384,
        max_token=32767,
        default_start=16384,
        native_rva=0x00852D80,
        native_stride=0x18,
        native_count=815,
        native_token_offset=0x04,
        native_token_bytes=4,
        native_include_zero=False,
    ),
    "appearance": DomainSpec(
        name="appearance",
        min_token=16384,
        max_token=32767,
        default_start=16384,
        native_rva=0x0072D440,
        native_stride=0xFF0,
        native_count=59,
        native_token_offset=0x04,
        native_token_bytes=4,
        native_include_zero=True,
    ),
}

DOMAINS: Tuple[str, ...] = tuple(DOMAIN_SPECS.keys())


class WireIdentityError(ValueError):
    """Raised when permanent wire identity validation or allocation fails."""


@lru_cache(maxsize=8)
def _parse_pe_sections(exe_path_str: str) -> Tuple[Tuple[int, int, int, int], ...]:
    path = Path(exe_path_str)
    if not path.is_file():
        raise WireIdentityError(f"host executable missing for native token scan: {path}")
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise WireIdentityError(f"invalid PE header in {path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 0x18 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise WireIdentityError(f"invalid PE signature in {path}")
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    sections: List[Tuple[int, int, int, int]] = []
    for i in range(num_sections):
        entry = sec_off + i * 40
        if entry + 40 > len(data):
            raise WireIdentityError(f"truncated PE section table in {path}")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, entry + 8)
        sections.append((vaddr, vsize, rptr, rsize))
    return tuple(sections)


def _rva_to_offset(sections: Tuple[Tuple[int, int, int, int], ...], rva: int, size: int) -> int:
    for vaddr, vsize, rptr, rsize in sections:
        span = max(vsize, rsize)
        if vaddr <= rva and rva + size <= vaddr + rsize and rva + size <= vaddr + span:
            return rptr + (rva - vaddr)
    raise WireIdentityError(f"RVA 0x{rva:08X} (+0x{size:X}) is not mapped inside PE raw sections")


@lru_cache(maxsize=64)
def _cached_native_tokens(exe_path_str: str, domain: str) -> frozenset[int]:
    if domain not in DOMAIN_SPECS:
        raise WireIdentityError(f"unknown wire identity domain {domain!r}")
    spec = DOMAIN_SPECS[domain]
    sections = _parse_pe_sections(exe_path_str)
    total_bytes = spec.native_count * spec.native_stride
    base_off = _rva_to_offset(sections, spec.native_rva, total_bytes)
    with open(exe_path_str, "rb") as stream:
        stream.seek(base_off)
        buf = stream.read(total_bytes)
    if len(buf) != total_bytes:
        raise WireIdentityError(
            f"short read for native {domain} table in {exe_path_str}: "
            f"got {len(buf)} of {total_bytes} bytes"
        )
    fmt = "<H" if spec.native_token_bytes == 2 else "<I"
    out: Set[int] = set()
    for i in range(spec.native_count):
        val = struct.unpack_from(fmt, buf, i * spec.native_stride + spec.native_token_offset)[0]
        if spec.native_include_zero or val != 0:
            out.add(int(val))
            out.add(int(val & 0xFFFF))
    return frozenset(out)


def read_native_host_tokens(host_exe: Path, domain: str) -> Set[int]:
    """Read native host table wire tokens directly from the PE binary."""
    return set(_cached_native_tokens(str(Path(host_exe).resolve()), domain))


def _empty_ledger() -> Dict[str, Any]:
    return {
        "schema": LEDGER_SCHEMA,
        "domains": {
            domain: {
                "min_token": DOMAIN_SPECS[domain].min_token,
                "max_token": DOMAIN_SPECS[domain].max_token,
                "high_water_mark": 0,
                "claims": {},
                **({"reserved_bands": []} if domain == "formation" else {}),
            }
            for domain in DOMAINS
        },
    }


def _normalize_ledger(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return _empty_ledger()
    out = _empty_ledger()
    raw_domains = raw.get("domains") if isinstance(raw.get("domains"), dict) else {}
    for domain in DOMAINS:
        spec = DOMAIN_SPECS[domain]
        dom_out = out["domains"][domain]
        src_dom = raw_domains.get(domain) if isinstance(raw_domains.get(domain), dict) else {}
        hwm = src_dom.get("high_water_mark", 0)
        if isinstance(hwm, int) and not isinstance(hwm, bool) and hwm >= 0:
            dom_out["high_water_mark"] = hwm
        claims = src_dom.get("claims") if isinstance(src_dom.get("claims"), dict) else {}
        norm_claims: Dict[str, Dict[str, Any]] = {}
        for entry in claims.values():
            if not isinstance(entry, dict):
                continue
            pack_id = entry.get("pack_id")
            source_key = entry.get("source_key")
            tok = entry.get("token")
            status = entry.get("status")
            if (not isinstance(pack_id, str) or not pack_id
                    or source_key is None
                    or isinstance(tok, bool) or not isinstance(tok, int)
                    or tok <= 0 or tok == APPEARANCE_HOLE_KEY
                    or status not in ("active", "retired")):
                continue
            tok_key = str(int(tok))
            existing = norm_claims.get(tok_key)
            if existing is not None and (
                existing["pack_id"] != pack_id or existing["source_key"] != str(source_key)
            ):
                raise WireIdentityError(
                    f"corrupted ledger in domain {domain!r}: token {tok} claimed by both "
                    f"'{existing['pack_id']}:{existing['source_key']}' and '{pack_id}:{source_key}'"
                )
            norm_claims[tok_key] = {
                "pack_id": pack_id,
                "source_key": str(source_key),
                "token": int(tok),
                "status": status,
                "assigned_at": entry.get("assigned_at"),
                "retired_at": entry.get("retired_at"),
            }
            if int(tok) > dom_out["high_water_mark"]:
                dom_out["high_water_mark"] = int(tok)
        dom_out["claims"] = norm_claims
        if domain == "formation":
            bands_raw = src_dom.get("reserved_bands")
            bands: List[Dict[str, Any]] = []
            if isinstance(bands_raw, list):
                for b in bands_raw:
                    if not isinstance(b, dict):
                        continue
                    bp = b.get("pack_id")
                    bs = b.get("start")
                    be = b.get("end")
                    bst = b.get("status")
                    if (isinstance(bp, str) and bp
                            and isinstance(bs, int) and not isinstance(bs, bool)
                            and isinstance(be, int) and not isinstance(be, bool)
                            and bs <= be and bst in ("active", "retired")):
                        bands.append({
                            "pack_id": bp,
                            "start": int(bs),
                            "end": int(be),
                            "status": bst,
                            "assigned_at": b.get("assigned_at"),
                            "retired_at": b.get("retired_at"),
                        })
                        if int(be) > dom_out["high_water_mark"]:
                            dom_out["high_water_mark"] = int(be)
            dom_out["reserved_bands"] = bands
        dom_out["min_token"] = spec.min_token
        dom_out["max_token"] = spec.max_token
    return out


class WireIdentityLedger:
    """In-memory view and atomic persistence wrapper for wire_identity_ledger."""

    def __init__(self, container: Optional[Dict[str, Any]] = None) -> None:
        if container is None:
            container = {"registry_version": "1.0", "installed_packs": []}
        self._container: Dict[str, Any] = dict(container)
        self._ledger: Dict[str, Any] = _normalize_ledger(container.get("wire_identity_ledger"))
        self._container["wire_identity_ledger"] = self._ledger

    @classmethod
    def load(cls, path: Optional[Path]) -> "WireIdentityLedger":
        if path is None or not Path(path).is_file():
            return cls()
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise WireIdentityError(f"wire identity registry must be a JSON object: {path}")
        if data.get("schema") == LEDGER_SCHEMA and "installed_packs" not in data:
            return cls({"wire_identity_ledger": data})
        return cls(data)

    def to_container_dict(self) -> Dict[str, Any]:
        out = dict(self._container)
        out["wire_identity_ledger"] = json.loads(json.dumps(self._ledger))
        return out

    def to_ledger_dict(self) -> Dict[str, Any]:
        return json.loads(json.dumps(self._ledger))

    def save(self, path: Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_container_dict(), indent=2, ensure_ascii=False) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=".wire_ledger_", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with open(fd, "w", encoding="utf-8") as stream:
                stream.write(payload)
            tmp_path.replace(target)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return target

    def seed_from_installed_packs(self, packs_root_base: Optional[Path] = None) -> None:
        """Seed formation reserved_bands from installed_packs[] when ledger lacks them."""
        installed = self._container.get("installed_packs")
        if not isinstance(installed, list):
            return
        dom = self._ledger["domains"]["formation"]
        known_active = {b["pack_id"] for b in dom.get("reserved_bands", []) if b["status"] == "active"}
        for entry in installed:
            if not isinstance(entry, dict):
                continue
            pid = entry.get("pack_id")
            tr = entry.get("token_range")
            if (isinstance(pid, str) and pid and pid not in known_active
                    and isinstance(tr, list) and len(tr) == 2
                    and all(isinstance(v, int) and not isinstance(v, bool) for v in tr)
                    and tr[0] <= tr[1]):
                now = time.strftime("%Y-%m-%dT%H:%M:%S")
                dom.setdefault("reserved_bands", []).append({
                    "pack_id": pid,
                    "start": int(tr[0]),
                    "end": int(tr[1]),
                    "status": "active",
                    "assigned_at": now,
                    "retired_at": None,
                })
                known_active.add(pid)
                if int(tr[1]) > dom["high_water_mark"]:
                    dom["high_water_mark"] = int(tr[1])

    def _forbidden_for_claim(
        self,
        domain: str,
        pack_id: str,
        source_key: Optional[str],
        *,
        native_tokens: Set[int],
        extra_forbidden: Optional[Set[int]] = None,
    ) -> Set[int]:
        blocked: Set[int] = {0, APPEARANCE_HOLE_KEY}
        blocked.update(native_tokens)
        if extra_forbidden:
            blocked.update(extra_forbidden)
        dom = self._ledger["domains"][domain]
        for entry in dom["claims"].values():
            same_pack = entry["pack_id"] == pack_id
            same_key = (source_key is not None and entry["source_key"] == str(source_key))
            if same_pack and same_key and entry["status"] == "active":
                continue
            # All active claims of other keys/packs and ALL retired claims (including
            # previously retired tokens of this or any other pack) cannot be reused
            # for a different key or different pack_id.
            if same_pack and same_key and entry["status"] == "retired":
                continue
            blocked.add(int(entry["token"]))
        return blocked

    def active_pack_band(self, pack_id: str) -> Optional[Tuple[int, int]]:
        """Return the single active formation reserved_band for pack_id, if any."""
        if not pack_id:
            return None
        self.seed_from_installed_packs()
        dom = self._ledger["domains"]["formation"]
        found: Optional[Tuple[int, int]] = None
        for existing in dom.get("reserved_bands", []):
            if existing["pack_id"] == pack_id and existing["status"] == "active":
                band = (int(existing["start"]), int(existing["end"]))
                if found is not None and found != band:
                    raise WireIdentityError(
                        f"formation ledger has conflicting active bands {found} and {band} "
                        f"for pack '{pack_id}'"
                    )
                found = band
        return found

    def active_claims_by_key(self, domain: str, pack_id: str) -> Dict[str, int]:
        """Return {source_key: token} for all active claims of (domain, pack_id)."""
        if domain not in DOMAIN_SPECS:
            raise WireIdentityError(f"unknown wire identity domain {domain!r}")
        if not pack_id:
            return {}
        if domain == "formation":
            self.seed_from_installed_packs()
        claims = self._ledger["domains"][domain]["claims"]
        by_key: Dict[str, int] = {}
        for entry in claims.values():
            if entry["pack_id"] == pack_id and entry["status"] == "active":
                sk = str(entry["source_key"])
                tok = int(entry["token"])
                prev = by_key.get(sk)
                if prev is not None and prev != tok:
                    raise WireIdentityError(
                        f"{domain} ledger has duplicate active claims {prev} and {tok} "
                        f"for '{pack_id}:{sk}'"
                    )
                by_key[sk] = tok
        return by_key

    def check_formation_band(
        self,
        pack_id: str,
        band: Tuple[int, int],
        *,
        host_exe: Optional[Path] = None,
        native_tokens: Optional[Set[int]] = None,
    ) -> None:
        if not pack_id:
            raise WireIdentityError("pack_id must be non-empty")
        start, end = int(band[0]), int(band[1])
        spec = DOMAIN_SPECS["formation"]
        if start < spec.min_token or end > spec.max_token or start > end:
            raise WireIdentityError(
                f"formation token band [{start}, {end}] is outside [{spec.min_token}, {spec.max_token}]"
            )
        for rs, re in NATIVE_FORMATION_RESERVED_BANDS:
            if not (end < rs or start > re):
                raise WireIdentityError(
                    f"formation token band [{start}, {end}] overlaps native reserved range [{rs}, {re}]"
                )
        nat = native_tokens if native_tokens is not None else read_native_host_tokens(
            host_exe or DEFAULT_HOST_EXE, "formation"
        )
        overlap_native = [t for t in nat if start <= t <= end]
        if overlap_native:
            raise WireIdentityError(
                f"formation token band [{start}, {end}] overlaps native host token(s) "
                f"{sorted(overlap_native)[:5]}"
            )
        self.seed_from_installed_packs()
        dom = self._ledger["domains"]["formation"]
        owns_active_band = False
        for existing in dom.get("reserved_bands", []):
            if existing["pack_id"] == pack_id and existing["status"] == "active":
                old_band = (int(existing["start"]), int(existing["end"]))
                if (start, end) != old_band:
                    raise WireIdentityError(
                        f"formation token band [{start}, {end}] for '{pack_id}' conflicts with "
                        f"already-active ledger band [{old_band[0]}, {old_band[1]}]; "
                        "renumbering an active pack's formation band is forbidden"
                    )
                owns_active_band = True
                continue
            if not (end < existing["start"] or start > existing["end"]):
                raise WireIdentityError(
                    f"formation token band [{start}, {end}] for '{pack_id}' overlaps "
                    f"{existing['status']} ledger band [{existing['start']}, {existing['end']}] "
                    f"of '{existing['pack_id']}'"
                )
        for claim in dom["claims"].values():
            tok = int(claim["token"])
            if claim["pack_id"] == pack_id and claim["status"] == "active":
                if not (start <= tok <= end):
                    raise WireIdentityError(
                        f"formation token band [{start}, {end}] for '{pack_id}' excludes "
                        f"already-active formation claim {tok} of '{pack_id}:{claim['source_key']}'; "
                        "renumbering existing formation bindings is forbidden"
                    )
                continue
            if (claim["pack_id"] == pack_id and claim["status"] == "retired"
                    and owns_active_band and start <= tok <= end):
                # This pack already owns this exact active band; a retired token
                # of the SAME pack inside that band is its own history, not
                # foreign ownership of the range.  Token allocation and
                # validate_pack_assignments still refuse reusing a retired token.
                continue
            if start <= tok <= end:
                raise WireIdentityError(
                    f"formation token band [{start}, {end}] for '{pack_id}' overlaps "
                    f"{claim['status']} ledger token {tok} of '{claim['pack_id']}:{claim['source_key']}'"
                )

    def allocate(
        self,
        domain: str,
        pack_id: str,
        source_keys: Iterable[Any],
        *,
        host_exe: Optional[Path] = None,
        native_tokens: Optional[Set[int]] = None,
        forbidden_tokens: Optional[Set[int]] = None,
        preferred_tokens: Optional[Dict[str, int]] = None,
        min_token: Optional[int] = None,
        max_token: Optional[int] = None,
        commit: bool = True,
        retire_missing: bool = False,
    ) -> Dict[str, int]:
        if domain not in DOMAIN_SPECS:
            raise WireIdentityError(f"unknown wire identity domain {domain!r}")
        if not pack_id:
            raise WireIdentityError("pack_id must be non-empty")
        spec = DOMAIN_SPECS[domain]
        lo = spec.min_token if min_token is None else int(min_token)
        hi = spec.max_token if max_token is None else int(max_token)
        if lo < 1 or hi > 0xFFFF or lo > hi:
            raise WireIdentityError(f"invalid allocation bounds [{lo}, {hi}] for {domain}")

        nat = native_tokens if native_tokens is not None else read_native_host_tokens(
            host_exe or DEFAULT_HOST_EXE, domain
        )
        dom = self._ledger["domains"][domain]
        claims = dom["claims"]
        extra_forbidden = set(forbidden_tokens or ())
        ordered_keys: List[str] = []
        seen_keys: Set[str] = set()
        for key in source_keys:
            sk = str(key)
            if sk not in seen_keys:
                ordered_keys.append(sk)
                seen_keys.add(sk)

        # Build active claims index for this pack_id and global blocked set.
        active_by_key: Dict[str, int] = {}
        global_blocked: Set[int] = {0, APPEARANCE_HOLE_KEY}
        global_blocked.update(nat)
        global_blocked.update(extra_forbidden)
        for entry in claims.values():
            tok = int(entry["token"])
            if entry["pack_id"] == pack_id and entry["status"] == "active":
                if entry["source_key"] in seen_keys and entry["source_key"] not in active_by_key:
                    active_by_key[entry["source_key"]] = tok
                    continue
            global_blocked.add(tok)

        result: Dict[str, int] = {}
        assigned_in_batch: Set[int] = set()
        # Pass 1: preserve existing active (pack_id, source_key) claims; fail closed if
        # changing bounds/forbidden sets would silently renumber an existing claim.
        for sk in ordered_keys:
            tok = active_by_key.get(sk)
            if tok is not None:
                if not (lo <= tok <= hi and tok != APPEARANCE_HOLE_KEY
                        and tok not in nat and tok not in extra_forbidden
                        and tok not in global_blocked
                        and tok not in assigned_in_batch):
                    raise WireIdentityError(
                        f"{domain} existing active claim '{pack_id}:{sk}' -> {tok} cannot be "
                        f"preserved under bounds [{lo}, {hi}]; refusing silent renumbering"
                    )
                result[sk] = tok
                assigned_in_batch.add(tok)

        # Pass 2: honor explicit preferred_tokens when legal and globally unblocked.
        if preferred_tokens:
            for sk in ordered_keys:
                if sk in result:
                    continue
                pref = preferred_tokens.get(sk)
                if pref is None or isinstance(pref, bool) or not isinstance(pref, int):
                    continue
                if (lo <= pref <= hi and pref != APPEARANCE_HOLE_KEY
                        and pref not in global_blocked and pref not in assigned_in_batch):
                    result[sk] = pref
                    assigned_in_batch.add(pref)

        # Pass 3: monotonic allocation above high_water_mark.
        cursor = max(lo, int(dom["high_water_mark"]) + 1)
        for sk in ordered_keys:
            if sk in result:
                continue
            while cursor <= hi and (
                cursor in global_blocked or cursor in assigned_in_batch or cursor == APPEARANCE_HOLE_KEY
            ):
                cursor += 1
            if cursor > hi:
                raise WireIdentityError(
                    f"wire identity domain {domain!r} exhausted [{lo}, {hi}] while allocating "
                    f"for pack '{pack_id}' key '{sk}'"
                )
            result[sk] = cursor
            assigned_in_batch.add(cursor)
            cursor += 1

        if commit:
            now = time.strftime("%Y-%m-%dT%H:%M:%S")
            # Retire removed active claims only when explicitly requested (final pack commit),
            # or retire superseded active claims if a key changed token.
            for existing in claims.values():
                if existing["pack_id"] == pack_id and existing["status"] == "active":
                    sk_old = existing["source_key"]
                    if sk_old in result:
                        if result[sk_old] != int(existing["token"]):
                            existing["status"] = "retired"
                            existing["retired_at"] = now
                    elif retire_missing:
                        existing["status"] = "retired"
                        existing["retired_at"] = now
            for sk in ordered_keys:
                tok = result[sk]
                tok_key = str(tok)
                existing = claims.get(tok_key)
                assigned_at = (
                    existing.get("assigned_at")
                    if existing and existing["pack_id"] == pack_id and existing["source_key"] == sk
                    else None
                ) or now
                claims[tok_key] = {
                    "pack_id": pack_id,
                    "source_key": sk,
                    "token": int(tok),
                    "status": "active",
                    "assigned_at": assigned_at,
                    "retired_at": None,
                }
                if tok > dom["high_water_mark"]:
                    dom["high_water_mark"] = int(tok)
        return result

    def validate_pack_assignments(
        self,
        pack_id: str,
        domain_assignments: Dict[str, Dict[Any, int]],
        *,
        host_exe: Optional[Path] = None,
        native_tokens_by_domain: Optional[Dict[str, Set[int]]] = None,
        source_tokens_by_domain: Optional[Dict[str, Dict[Any, int]]] = None,
        formation_band: Optional[Tuple[int, int]] = None,
    ) -> None:
        if not pack_id:
            raise WireIdentityError("pack_id must be non-empty")
        self.seed_from_installed_packs()
        if formation_band is not None:
            self.check_formation_band(
                pack_id,
                formation_band,
                host_exe=host_exe,
                native_tokens=(native_tokens_by_domain or {}).get("formation"),
            )
        for domain, mapping in domain_assignments.items():
            if domain not in DOMAIN_SPECS:
                raise WireIdentityError(f"unknown wire identity domain {domain!r}")
            spec = DOMAIN_SPECS[domain]
            nat = (
                native_tokens_by_domain[domain]
                if native_tokens_by_domain and domain in native_tokens_by_domain
                else read_native_host_tokens(host_exe or DEFAULT_HOST_EXE, domain)
            )
            dom = self._ledger["domains"][domain]
            claims = dom["claims"]
            token_to_source: Dict[int, str] = {}
            src_toks = (source_tokens_by_domain or {}).get(domain) or {}
            # Check cross-pack and intra-pack historical claims, and active per-key bindings.
            token_owners: Dict[int, Tuple[str, str, str]] = {}
            active_by_key: Dict[str, int] = {}
            for existing in claims.values():
                t = int(existing["token"])
                owner_pack = existing["pack_id"]
                owner_sk = str(existing["source_key"])
                owner_status = existing["status"]
                token_owners[t] = (owner_pack, owner_sk, owner_status)
                if owner_pack == pack_id and owner_status == "active":
                    prev_tok = active_by_key.get(owner_sk)
                    if prev_tok is not None and prev_tok != t:
                        raise WireIdentityError(
                            f"{domain} ledger has duplicate active claims {prev_tok} and {t} "
                            f"for '{pack_id}:{owner_sk}'"
                        )
                    active_by_key[owner_sk] = t

            for raw_key, raw_tok in mapping.items():
                sk = str(raw_key)
                if isinstance(raw_tok, bool) or not isinstance(raw_tok, int):
                    raise WireIdentityError(
                        f"{domain} entry '{pack_id}:{sk}' token {raw_tok!r} is not an integer"
                    )
                tok = int(raw_tok)
                if not spec.min_token <= tok <= spec.max_token or tok == APPEARANCE_HOLE_KEY:
                    raise WireIdentityError(
                        f"{domain} entry '{pack_id}:{sk}' token {tok} is outside permanent domain "
                        f"[{spec.min_token}, {spec.max_token}] (hole=0x{APPEARANCE_HOLE_KEY:X})"
                    )
                if tok in nat:
                    raise WireIdentityError(
                        f"{domain} entry '{pack_id}:{sk}' token {tok} collides with native host table"
                    )
                src_tok = src_toks.get(raw_key, src_toks.get(sk))
                if src_tok is not None and tok == int(src_tok):
                    raise WireIdentityError(
                        f"{domain} entry '{pack_id}:{sk}' token {tok} reuses source token {src_tok}"
                    )
                prev_sk = token_to_source.get(tok)
                if prev_sk is not None and prev_sk != sk:
                    raise WireIdentityError(
                        f"{domain} token {tok} is duplicated in '{pack_id}' between '{prev_sk}' and '{sk}'"
                    )
                token_to_source[tok] = sk
                bound_tok = active_by_key.get(sk)
                if bound_tok is not None and bound_tok != tok:
                    raise WireIdentityError(
                        f"{domain} entry '{pack_id}:{sk}' attempts to change active permanent token "
                        f"{bound_tok} -> {tok}; renumbering an existing active binding is forbidden"
                    )
                owner = token_owners.get(tok)
                if owner is not None:
                    owner_pack, owner_sk, owner_status = owner
                    if owner_pack != pack_id:
                        raise WireIdentityError(
                            f"{domain} token {tok} for '{pack_id}:{sk}' is already {owner_status} "
                            f"under '{owner_pack}:{owner_sk}'; cross-pack reuse is forbidden"
                        )
                    if owner_sk != sk:
                        raise WireIdentityError(
                            f"{domain} token {tok} for '{pack_id}:{sk}' was previously {owner_status} "
                            f"for '{owner_pack}:{owner_sk}'; historical token reuse is forbidden"
                        )
                    if owner_status == "retired":
                        raise WireIdentityError(
                            f"{domain} token {tok} for '{pack_id}:{sk}' was previously retired and "
                            "cannot be silently reactivated under a different claim"
                        )
                if domain == "formation" and formation_band is not None:
                    if not formation_band[0] <= tok <= formation_band[1]:
                        raise WireIdentityError(
                            f"formation token {tok} for '{pack_id}:{sk}' is outside declared "
                            f"formation band [{formation_band[0]}, {formation_band[1]}]"
                        )

    def commit_pack_assignments(
        self,
        pack_id: str,
        domain_assignments: Dict[str, Dict[Any, int]],
        *,
        host_exe: Optional[Path] = None,
        native_tokens_by_domain: Optional[Dict[str, Set[int]]] = None,
        source_tokens_by_domain: Optional[Dict[str, Dict[Any, int]]] = None,
        formation_band: Optional[Tuple[int, int]] = None,
        retire_missing: bool = True,
    ) -> None:
        self.validate_pack_assignments(
            pack_id,
            domain_assignments,
            host_exe=host_exe,
            native_tokens_by_domain=native_tokens_by_domain,
            source_tokens_by_domain=source_tokens_by_domain,
            formation_band=formation_band,
        )
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        for domain, mapping in domain_assignments.items():
            dom = self._ledger["domains"][domain]
            claims = dom["claims"]
            active_map = {str(k): int(v) for k, v in mapping.items()}
            if retire_missing:
                for entry in claims.values():
                    if entry["pack_id"] == pack_id and entry["status"] == "active":
                        sk_old = entry["source_key"]
                        if sk_old not in active_map:
                            entry["status"] = "retired"
                            entry["retired_at"] = now
                        elif active_map[sk_old] != int(entry["token"]):
                            raise WireIdentityError(
                                f"{domain} entry '{pack_id}:{sk_old}' cannot change active token "
                                f"{entry['token']} -> {active_map[sk_old]} during commit"
                            )
            for raw_key, raw_tok in mapping.items():
                sk = str(raw_key)
                tok = int(raw_tok)
                tok_key = str(tok)
                existing = claims.get(tok_key)
                assigned_at = (
                    existing.get("assigned_at")
                    if existing and existing["pack_id"] == pack_id and existing["source_key"] == sk
                    else None
                ) or now
                claims[tok_key] = {
                    "pack_id": pack_id,
                    "source_key": sk,
                    "token": tok,
                    "status": "active",
                    "assigned_at": assigned_at,
                    "retired_at": None,
                }
                if tok > dom["high_water_mark"]:
                    dom["high_water_mark"] = tok
        if formation_band is not None:
            fdom = self._ledger["domains"]["formation"]
            bands = fdom.setdefault("reserved_bands", [])
            start, end = int(formation_band[0]), int(formation_band[1])
            for existing in bands:
                if existing["pack_id"] == pack_id and existing["status"] == "active":
                    if existing["start"] == start and existing["end"] == end:
                        break
                    raise WireIdentityError(
                        f"formation token band [{start}, {end}] for '{pack_id}' cannot replace "
                        f"active band [{existing['start']}, {existing['end']}] during commit"
                    )
            else:
                bands.append({
                    "pack_id": pack_id,
                    "start": start,
                    "end": end,
                    "status": "active",
                    "assigned_at": now,
                    "retired_at": None,
                })
            if end > fdom["high_water_mark"]:
                fdom["high_water_mark"] = end

    def retire_pack(self, pack_id: str, *, remove_from_installed: bool = False) -> int:
        """Retire all active ledger claims of pack_id without allowing reuse."""
        if not pack_id:
            raise WireIdentityError("pack_id must be non-empty")
        self.seed_from_installed_packs()
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        retired_count = 0
        for domain in DOMAINS:
            dom = self._ledger["domains"][domain]
            for entry in dom["claims"].values():
                if entry["pack_id"] == pack_id and entry["status"] == "active":
                    entry["status"] = "retired"
                    entry["retired_at"] = now
                    retired_count += 1
            if domain == "formation":
                for band in dom.get("reserved_bands", []):
                    if band["pack_id"] == pack_id and band["status"] == "active":
                        band["status"] = "retired"
                        band["retired_at"] = now
                        retired_count += 1
        if remove_from_installed and isinstance(self._container.get("installed_packs"), list):
            self._container["installed_packs"] = [
                entry for entry in self._container["installed_packs"]
                if not (isinstance(entry, dict) and entry.get("pack_id") == pack_id)
            ]
        return retired_count


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Manage permanent multi-pack wire identity ledger.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_inspect = sub.add_parser("inspect", help="Print ledger summary for each domain")
    p_inspect.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY_PATH)

    p_retire = sub.add_parser("retire", help="Mark a pack's active claims as retired (non-reusable)")
    p_retire.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY_PATH)
    p_retire.add_argument("--pack-id", required=True)
    p_retire.add_argument("--remove-installed", action="store_true")

    args = parser.parse_args(argv)
    ledger = WireIdentityLedger.load(args.registry)
    if args.cmd == "inspect":
        summary = {}
        for dom_name, dom in ledger.to_ledger_dict()["domains"].items():
            claims = list(dom["claims"].values())
            summary[dom_name] = {
                "range": [dom["min_token"], dom["max_token"]],
                "high_water_mark": dom["high_water_mark"],
                "active": sum(1 for c in claims if c["status"] == "active"),
                "retired": sum(1 for c in claims if c["status"] == "retired"),
            }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "retire":
        retired = ledger.retire_pack(args.pack_id, remove_from_installed=args.remove_installed)
        ledger.save(args.registry)
        print(json.dumps({"pack_id": args.pack_id, "retired_entries": retired, "registry": str(args.registry)}))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
