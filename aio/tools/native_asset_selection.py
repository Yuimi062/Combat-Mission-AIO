#!/usr/bin/env python3
"""Offline model of the native CMBS filename selection routine FUN_00695A20.

The native routine takes a requested archive name, a mode flag and the
container's last active-tag snapshot, scans the container+0x94 registry for
keys with the same stem and the exact four-byte extension, filters those keys
by a strict bracket-tail grammar, tokenizes the first bracket group, and runs
the ordered active tags against the surviving candidates.  This module is a
pure-bytes model of that data flow.  It performs no file I/O, no basename or
directory handling, no case folding and no host/scenario reconstruction.

Native data flow (aio/analysis/porting_wave55_native_cmbs.json,
/functions/58/listing, 752 untruncated instructions):

    mode branch          00695A69 CMP [EBX+0x10],0 / 00695A80 JZ 00695E4A
    default copy         00695E4A..00695E60 (FUN_00462270, mode-dependent size)
    mode!=0 substr        00695A86..00695AA0 substr(0, max(size-4, 0))
    ring count gate      00695B14 CMP [EDI+0x34],0 / 00695B18 JZ 00696445
    snapshot gate        00695B1E LEA ECX,[EDI+0x24] / CALL 005D99D0
                         00695B2C/2E begin==end -> skip tag work
    size gate            00695B37..3D CMP ECX,5 / JL 00696445
    extension split      00695B43..55 substr(size-4, 4)
    dot gate             00695B70 CMP byte [EAX],0x2e / 00695B73 JNZ 00696415
    candidate scan       00695BB9 PUSH 1 / 00695BC5 CALL 00696E20 (strict=1)
    bracket body         00695C32 PUSH 0x5b / 00695C71 PUSH 0x5d
    token charset        0x00BAA550 = "_-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    selection loop      00696007..006961E4 (gate scan, prune-from-0, erase tag)
    winner scan         006961FF..00696212 (first entry with set size 0)
    output compose      00696231 mode test / 00696248 append ext / 0069624D miss

The caller-visible stage results are grounded in the same listing and in the
normalization notes (aio/analysis/porting_appearance_filename_key_normalization.json,
T1-T12): the extension is exactly the last four bytes with only byte 0 tested
against '.', the registry comparator is byte-exact (C15, FUN_0046D1D0), and the
strict tail scanner accepts spaces and bracket groups outside a group while
never requiring the final group to be closed.

Evidence grades: the FUN_00695A20 loop and the FUN_00697D20 erase fast path
come from native Listings (752-row listing here; 165-row Listing for
00697D20, where 00697E8D sets the set size to 0).  The per-node size
decrement inside FUN_00515530 is VERIFIED_DECOMPILED_ONLY
(``if (param_1[1] != 0) param_1[1] -= 1;``), so the erase accounting rests on
that C body plus the 00697D20 fast path, not on a Listing of the decrement.
FUN_00479F20 (container+0x94 lower_bound) reuses the existing complete 48-row
native body in porting_wave55_native_cmbs.json /functions/44.
"""

from __future__ import annotations

from typing import Iterable

__all__ = ["select_native_filename"]

# 0x00BAA550: identifier bytes used by FUN_00698A60/FUN_006989B0 for the
# bracket-body token runs (exactly 0x40 bytes, case-sensitive).
IDENTIFIER_BYTES = frozenset(
    b"_-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

_LEFT_BRACKET = 0x5B  # '['
_RIGHT_BRACKET = 0x5D  # ']'
_SPACE = 0x20
_DOT = 0x2E
_EXTENSION_BYTES = 4


def _default_output(request: bytes, mode: int) -> bytes:
    """T1 default: mode 0 copies the request, any other mode strips 4 bytes.

    00695E4A..00695E60 copies the full size; the non-zero branch at
    00695A86..00695AA0 computes max(size-4, 0) with CMOVLE and copies that
    prefix.  The strip is unconditional, so it can shorten a name that has no
    dot or is shorter than four bytes.
    """
    if mode == 0:
        return bytes(request)
    keep = len(request) - _EXTENSION_BYTES
    return bytes(request[:keep]) if keep > 0 else b""


def _strict_tail_ok(tail: bytes) -> bool:
    """FUN_00696E20 strict=1 tail grammar over key[stem_len:key_len-4].

    00696F66..00696FC7 scans with a single in-group flag: outside a group a
    single space continues, '[' opens the group and any other byte rejects;
    inside a group ']' closes it and every other byte stays inside.  The loop
    exit only inspects the validity byte, so an unterminated '[' tail passes.
    """
    in_group = False
    for byte in tail:
        if in_group:
            if byte == _RIGHT_BRACKET:
                in_group = False
        elif byte == _LEFT_BRACKET:
            in_group = True
        elif byte == _SPACE:
            continue
        else:
            return False
    return True


def _first_group_tokens(base: bytes) -> frozenset[bytes]:
    """Tokens of the first '['..']' group of a candidate stem, per T7/T8.

    Both memchr-style searches start at the candidate base (00695C32/00695C71),
    so a ']' before the first '[' yields an empty/negative body and the
    candidate contributes no tokens.  Only the first group contributes; a body
    of length <= 0 is skipped.  Runs of IDENTIFIER_BYTES are the tokens and are
    deduplicated as the native std::set does.
    """
    left = base.find(b"[")
    if left < 0:
        return frozenset()
    right = base.find(b"]")
    if right < 0 or right <= left + 1:
        return frozenset()
    body = base[left + 1:right]
    tokens: set[bytes] = set()
    start = 0
    length = len(body)
    while start < length:
        if body[start] in IDENTIFIER_BYTES:
            end = start + 1
            while end < length and body[end] in IDENTIFIER_BYTES:
                end += 1
            tokens.add(bytes(body[start:end]))
            start = end
        else:
            start += 1
    return frozenset(tokens)


def _strict_candidates(request: bytes, registry_keys: Iterable[bytes]) -> list[tuple[bytes, frozenset[bytes]]]:
    """Apply the T12 registry scan, T7 body extraction, T8 tokens and T9 filter.

    Returns (full registry key, token set) pairs in native container order,
    which is the byte-exact ascending key order of container+0x94
    (FUN_00696E20 emits successors in order; comparator FUN_0046D1D0 is
    byte-exact).  Keys are deduplicated as a set would be.
    """
    stem = request[:-_EXTENSION_BYTES]
    extension = request[-_EXTENSION_BYTES:]
    stem_len = len(stem)
    unique = {bytes(key) for key in registry_keys}
    matched: list[tuple[bytes, frozenset[bytes]]] = []
    for key in sorted(unique):
        if len(key) <= _EXTENSION_BYTES:
            # 00696E20 requires ext_len < key_len (4 < len(key)).
            continue
        if key[:stem_len] != stem:
            continue
        if key[-_EXTENSION_BYTES:] != extension:
            continue
        if not _strict_tail_ok(key[stem_len:-_EXTENSION_BYTES]):
            continue
        tokens = _first_group_tokens(key[:-_EXTENSION_BYTES])
        if not tokens:
            continue
        matched.append((key, tokens))
    return matched


def _run_active_tags(
    candidates: list[tuple[bytes, frozenset[bytes]]], active_tags: list[bytes]
) -> bytes | None:
    """Ordered-tag selection loop, FUN_00695A20 00696007..006961E4.

    For each active tag in snapshot order: when no surviving candidate's
    remaining set contains the tag, the tag is ignored (0069604A JMP
    006961E4).  Otherwise the walk restarts at entry 0 (0069604F), candidates
    that contain the tag have that one token erased (00696074 CALL 00697D20),
    and candidates without it are removed with a 0x20-byte entry shift
    (00696093..00696140).  Order is preserved.  The winner is the first
    survivor whose remaining set size is 0 (006961FF..00696212); no survivor
    yields the default.

    Evidence grade: the loop itself and the 00697D20 fast path (00697E8D
    ``MOV dword ptr [EBX+0x4],0``) come from native Listings.  The per-node
    size decrement lives in the C body of FUN_00515530
    (``if (param_1[1] != 0) param_1[1] -= 1;``) and is
    VERIFIED_DECOMPILED_ONLY: no Listing for that decrement was captured.
    The model only needs the resulting size arithmetic, which that C body and
    the 00697D20 fast path settle.
    """
    alive: list[tuple[bytes, set[bytes]]] = [
        (key, set(tokens)) for key, tokens in candidates
    ]
    for tag in active_tags:
        if not any(tag in tokens for _, tokens in alive):
            continue
        survivors: list[tuple[bytes, set[bytes]]] = []
        for key, tokens in alive:
            if tag in tokens:
                remaining = set(tokens)
                remaining.discard(tag)
                survivors.append((key, remaining))
        alive = survivors
        if not alive:
            break
    for key, remaining in alive:
        if not remaining:
            return key
    return None


def select_native_filename(
    request: bytes,
    registry_keys: Iterable[bytes],
    active_tags: Iterable[bytes],
    *,
    mode: int = 0,
) -> dict:
    """Model FUN_00695A20 for explicit bytes-only inputs.

    ``request`` is the full requested archive name (stem plus its last four
    bytes, normally ".mds").  ``registry_keys`` is the container+0x94 key set,
    each key a full name with the extension.  ``active_tags`` is the last
    active-tag snapshot in push order; an empty iterable is the known-empty
    snapshot, not an unknown one.  ``mode`` 0 keeps the extension in the
    returned name, any other mode returns the four-byte-stripped name.

    Returns a dict with:

    ``output_name``      bytes: resolved full name (mode 0) or stem (mode != 0);
                         the mode-dependent default when no tagged winner.
    ``selected_key``     bytes | None: full registry key including extension,
                         only for a tagged winner; None on the default path.
    ``used_default``     bool: True whenever no tagged winner was found.
    ``candidate_keys``   list[bytes]: full keys that passed the strict tail
                         grammar and produced at least one bracket token,
                         sorted in unsigned byte order.
    ``reason``           str: which native stage produced the result.

    The result is a registry-key outcome only.  It does not claim archive
    membership, physical-entry uniqueness, runtime scenario state, or that the
    winning variant file exists.  Duplicate registry keys remain one key.
    """
    request = bytes(request)
    mode = int(mode)
    tags = [bytes(tag) for tag in active_tags]

    default = _default_output(request, mode)

    def result(
        output_name: bytes,
        selected_key: bytes | None,
        candidate_keys: list[bytes],
        reason: str,
    ) -> dict:
        return {
            "output_name": output_name,
            "selected_key": selected_key,
            "used_default": selected_key is None,
            "candidate_keys": candidate_keys,
            "reason": reason,
        }

    # 00695B37..3D (size < 5) and 00695B70/73 (byte size-4 is not '.')
    if len(request) < 5:
        return result(default, None, [], "request shorter than 5 bytes; native default")
    if request[-_EXTENSION_BYTES] != _DOT:
        return result(
            default,
            None,
            [],
            "request byte at size-4 is not '.'; native default",
        )

    candidates = _strict_candidates(request, registry_keys)
    candidate_keys = [key for key, _ in candidates]

    # 00695B14/18 count gate and 00695B2C/2E snapshot begin==end: the tag stage
    # does not run for a known-empty snapshot.
    if not tags:
        return result(
            default,
            None,
            candidate_keys,
            "empty active-tag snapshot; native default",
        )
    if not candidates:
        return result(
            default,
            None,
            [],
            "no registry key matches stem, exact 4-byte extension and strict tail",
        )

    winner = _run_active_tags(candidates, tags)
    if winner is None:
        return result(
            default,
            None,
            candidate_keys,
            "active tags left no candidate with an empty remaining token set; native default",
        )

    name = winner if mode == 0 else winner[:-_EXTENSION_BYTES]
    return result(
        name,
        winner,
        candidate_keys,
        "tagged winner selected by the ordered active-tag loop",
    )
