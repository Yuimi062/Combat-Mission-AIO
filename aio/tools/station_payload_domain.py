#!/usr/bin/env python3
"""Consumer-domain payload conversion for CMBS class 3/5/12 station descriptors.

The wave-25 crosswalk compared the 24-byte descriptor payload after excluding
the low 16 bits of the unaligned ``+0x12`` DWORD, because class-1 primary
selectors legitimately differ there.  That exclusion is correct for a
*selector* class but not for classes whose payload is an index into a
title-local table: for those classes an equal number is not an identity, and a
byte-equal descriptor payload cannot prove that the same row is consumed.

This module resolves exactly the three remaining classes from the captured
consumers, not from descriptor-row similarity:

* class 5 (dispatch case 1, ``FUN_0075F8A0`` CMBS / ``FUN_00757B80`` host)
  indexes the 0x30-byte ammo/loadout pool at ``0x00B94C34`` (CMBS) /
  ``0x00B8F454`` (host).  The captured consumers read only the pool row's
  ``+0x00`` (a key into the 0x2C-stride projectile table), ``+0x04`` (effect
  scalar), ``+0x0C``/``+0x10`` (count factors), the projectile row's ``+0x00``
  and ``+0x1C`` (presence/flag predicates), the effect-flag byte reached
  through the projectile row's ``+0x00``, and ``+0x28`` (a sound-definition
  index).  Those values, not the pool index, define the equivalence.  The
  ``+0x28`` source index is resolved by definition name to the host sound id;
  zero is the no-sound sentinel.
* class 12 (dispatch case 0) constructs no object, but two captured consumers
  index a 0x10-byte table with the descriptor payload:
  ``FUN_0066C160`` reads ``0x00AEC624 + p*0x10`` (``+0x00`` and ``+0x04``)
  and ``FUN_0076CCF0`` reads ``+0x08``; the host pair is ``FUN_00664950`` /
  ``FUN_00765080`` over ``0x00A86F44 + p*0x10``.  The two tables are
  byte-identical over the proven rows, so the payload must select the row with
  the same *content*, which may be a different index only when the host row at
  that index is byte-identical.
* class 3 (dispatch case 5, mortar) selects a 0x228-byte profile row at
  ``0x00A9D3B0`` (CMBS) / ``0x150-byte`` row at ``0x00ADDBE0`` (host).  The
  captured consumers read the row's type (``+0x0C``), count (``+0x18``), the
  ``(ammo id, float)`` list starting at ``+0x1C``, ``+0xE4`` and the two
  ``+0xEC``/``+0xF0`` indices, and the first ammo row's ``+0x14``,
  ``+0x2C``, ``+0x48`` and ``+0x4C`` fields (``FUN_005C4560`` host mirror
  ``FUN_005BE250``).  The profile's list entries are CMBS ammo ids; they are
  translated through the same-run ammo crosswalk before comparison, because
  the host profile must select the same *host* ammo rows the station's ammo
  consumer will use.

  No static host row can carry the same-run private Ammo ids, so the module
  also builds a private host 0x150-byte profile row with
  ``class3_convert_profile``: the source bytes' first 0x150 bytes are copied
  (the captured consumers read the same offsets in both titles and the source's
  extra 0xD8 tail has no host slot), the self id/stream key/Name ordinal/Ammo
  ids are rewritten, and every boundary is proved before the row is handed to
  the standalone mortar union (``aio/middleware/src/station_mortar_union.h``).
  The descriptor payload carries ``0x4D000000|source_profile_id``; the union
  replaces it with the dense installed row after all packs are registered.

Nothing here guesses a table capacity.  Class-3/class-12 rows are checked
against their own leading id (which equals the row index in every proven
row); class-5 extents are bounded by the adjacent structures named above.  A
descriptor candidate list is supplied by the caller from actual host descriptor
rows with an equal 22-byte payload outside the low 16 payload bits, so the
search never leaves the rows the host engine can actually reach.

The returned dictionaries are JSON-friendly; raw bytes are hex strings.  The
module is imported by ``vehicle_row_crosswalk.Gates.descriptor`` so the vehicle
producer and the importer demand pass read one resolution, not two.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCHEMA = "aio.cmx2.station-payload-domain/v1"

# ---------------------------------------------------------------------------
# Class 5: the 0x30-byte ammo/loadout pool and its 0x2C projectile rows.
# ---------------------------------------------------------------------------
# CMBS FUN_0075F8A0 case 1 (0x0075F8A0 @0x0075F9D4..0x0075FA5E):
#   EDI = descriptor payload; EDI = EDI*0x30; EAX = EDI+0x00B94C34
#   CALL FUN_005022D0(vehicle+0x2A4, &local_3C, pool_row)
#   row+0x00 is compared with the tree node key, row+0x0C*row+0x10 caps the
#   allocation.  The pool ends at the descriptor table's id-first base
#   0x00B94E40: row 10 starts at 0x00B94E14 and its last DWORD overlaps the
#   descriptor row 0 id (zero), so only 11 rows are within the structure.
# Host mirror FUN_00757B80 case 1 @0x00757CD4..0x00757D4B uses 0x00B8F454 and
# the same stride; the next structure is the 0x14-stride table at 0x00B8F814
# read by FUN_00765080 @0x0076649B/0x007664C2, so the pool has 20 rows
# (0x00B8F454 + 20*0x30 = 0x00B8F814).
CLASS5_SOURCE_POOL_BASE = 0x00B94C34
CLASS5_HOST_POOL_BASE = 0x00B8F454
CLASS5_POOL_STRIDE = 0x30
CLASS5_SOURCE_POOL_ROWS = 11
CLASS5_HOST_POOL_ROWS = 20

# The pool row's +0x00 selects a 0x2C-byte projectile row:
#   source FUN_00761740 @0x007617A1: 0x00A9B6D8 + [pool+0]*0x2C,
#                                    row+0x1C at 0x00A9B6F4 (base+0x1C)
#   host   FUN_00759A60 @0x00759ABC: 0x00ADD198 + [pool+0]*0x2C,
#                                    row+0x1C at 0x00ADD1B4 (base+0x1C)
CLASS5_SOURCE_PROJECTILE_BASE = 0x00A9B6D8
CLASS5_HOST_PROJECTILE_BASE = 0x00ADD198
CLASS5_PROJECTILE_STRIDE = 0x2C

# The projectile row's +0x00 is the index into the 0xC-byte effect table:
#   source FUN_0076CCF0 @0x0076DDA6: (&DAT_00B5F6DC)[value*0xC] != 0
#   host   FUN_00765080 @0x00766136: (&DAT_00B224DC)[value*0xC] != 0
CLASS5_SOURCE_EFFECT_BASE = 0x00B5F6DC
CLASS5_HOST_EFFECT_BASE = 0x00B224DC
CLASS5_EFFECT_STRIDE = 0x0C

CLASS5_CONSUMER_SITES = {
    "source_constructor": "0x0075F8A0 case 1 @0x0075F9D4..0x0075FA5E",
    "host_constructor": "0x00757B80 case 1 @0x00757CD4..0x00757D4B",
    "source_effect": "0x0076CCF0 @0x0076DBA2 reads effect flag; @0x0076DB95 reads row+0x1C",
    "host_effect": "0x00765080 @0x00765F32 reads effect flag; @0x00765F25 reads row+0x1C",
    "source_presence": "0x00761740 @0x0076179C; 0x00793B90 @0x00793C54; 0x006D9350 @0x006D9700",
    "host_presence": "0x00759A60 @0x00759ABC; 0x00788B70 @0x00788CD2; 0x006D0EB0 @0x006D1267",
    "source_refill": "0x00556D40 @0x00556E2F..0x00556E62 (pool+0x00 is the count-map key)",
    "host_refill": "0x00550A80 @0x00550B6F (same map key role)",
    # The pool row's +0x28 is a sound-definition index, not a pointer: the
    # consumer loads it into ECX (the __fastcall first argument) and calls the
    # per-title sound-packet wrapper, which stores it as the Packet_Sound id and
    # plays it through the per-title 0x54-stride sound-definition table.
    "source_sound": "0x00790610 @0x007909F1: MOV ECX,[EDI+0xB94C5C] (pool+0x28); "
                    "CALL 0x006D31F0 (ECX = sound id); 0x006D2BD0 resolves it "
                    "through 0x00D47AE4+id*0x54",
    "host_sound": "0x00788B70 @0x00788F5A: MOV ECX,[EBX+0xB8F47C] (pool+0x28); "
                  "CALL 0x006CAE60 (ECX = sound id); 0x006CA840 resolves it "
                  "through 0x00E24E24+id*0x54",
}

# The pool row's +0x28 is a title-local sound-definition index.
#   dispatch:  source FUN_00790610 @0x007909F1 / host FUN_00788B70 @0x00788F5A
#              load it into ECX and call the sound-packet wrapper
#              (source FUN_006D31F0 / host FUN_006CAE60).  Both wrappers are
#              fastcall and start with ``if (id != 0)``: zero is the legal
#              no-sound sentinel and constructs no packet and plays nothing.
#   playback:  source FUN_006D2BD0 checks ``0x4E9 < id`` and reads the name
#              entry 0x00D47AE4 + id*0x54 (state array 0x00D7DD70);
#              host FUN_006CA840 checks ``0x4EF < id`` and reads
#              0x00E24E24 + id*0x54 (state array 0x00E5B1C0).
# The entry's leading NUL-terminated text is the sound-definition name; it is
# the cross-title identity.  Verified pairs: source 70 / host 75 are both
# "launcher smoke", and a raw copy of 70 would select the host's 70
# "launcher smaw" (a different definition), which is why the index is resolved
# by name instead of copied or assumed equal.
CLASS5_SOURCE_SOUND_TABLE_BASE = 0x00D47AE4
CLASS5_HOST_SOUND_TABLE_BASE = 0x00E24E24
CLASS5_SOUND_ENTRY_STRIDE = 0x54
CLASS5_SOURCE_SOUND_LIMIT = 0x4E9
CLASS5_HOST_SOUND_LIMIT = 0x4EF
CLASS5_SOUND_NAME_BYTES = 0x3C
CLASS5_SOUND_IDENTITY_SCHEMA = "aio.cmx2.class5-sound-identity.v1"
CLASS5_SOUND_STATUS_RESOLVED = "resolved_sound_identity"
CLASS5_SOUND_STATUS_SILENT = "silent_no_sound"
CLASS5_SOUND_STATUS_BLOCKED = "blocked_sound_identity"
# A pool row whose sound is shipped by this run's private export carries that
# run's private definition id at +0x28.  ``host_sound_id`` stays null: the host
# definition is never consulted for such a row.
CLASS5_SOUND_STATUS_PRIVATE = "resolved_private_sound_identity"

# The same-run private sound export assigns every shipped CMBS definition an AIO
# private id derived from the source definition index (``0x800 + index``), which
# the runtime module registers above the host's own rows.  A class-3 profile that
# ships such a definition must carry that id at ``+0xE8``; the source id is never
# installed and a same-named host row is never substituted for it.  These
# constants mirror the export producer's rule; they are the validation bound, not
# a second assignment.
CLASS5_SOUND_PRIVATE_ID_BASE = 0x800
CLASS5_SOUND_PRIVATE_SOURCE_ID_MIN = 1
CLASS5_SOUND_PRIVATE_SOURCE_ID_MAX = 16383
CLASS5_SOUND_PRIVATE_NAME_PREFIX = "aio_cmbs_"
CLASS5_SOUND_PRIVATE_NAME_BYTES = 60

# The class-5 station descriptor's unaligned payload DWORD (+0x0E) selects the
# pool row.  A private descriptor carries this tag instead of a pack-local index;
# the class-5 pool union binds it to the assigned union pool row.
CLASS5_POOL_REFERENCE_BASE = 0x4E000000
CLASS5_POOL_REFERENCE_MASK = 0x00FFFFFF

# The pool row's +0x00 names a Grenade row; a private pool row carries this tag
# and the Grenade table union resolves it to the installed row.
CLASS5_GRENADE_REFERENCE_BASE = 0x48000000
CLASS5_GRENADE_REFERENCE_MASK = 0x00FFFFFF

# Fields whose value is an index/id into a title-local domain.  A private pool
# row keeps the source bytes for the reads the captured consumers index; +0x00
# is rewritten to the installed Grenade row tag and +0x28 is rewritten to the
# host sound-definition index resolved by name.  Neither is copied raw.
CLASS5_POOL_TITLE_LOCAL_ID_OFFSETS = (0x00, 0x28)
CLASS5_POOL_FIELD_NAMES = {
    0x00: "grenade_row_reference",
    0x04: "effect_scalar_f32",
    0x08: "rate_f32",
    0x0C: "count_factor_u32",
    0x10: "count_u32",
    0x14: "multiplier_u32",
    0x18: "duration_u32",
    0x1C: "gate_flag_u8",
    0x20: "spread_base_f32",
    0x24: "spread_degrees_f32",
    0x28: "sound_definition_index_u32",
}

# ---------------------------------------------------------------------------
# Class 12: the 0x10-byte descriptor payload table.
# ---------------------------------------------------------------------------
# source FUN_0066C160 @0x0066C32C reads +0x04 (0x00AEC628) and @0x0066C40B
# reads +0x00 (0x00AEC624); FUN_0076CCF0 @0x0076DD29 reads +0x08
# (0x00AEC62C).  Host FUN_00664950 @0x00664B1C/+0x00664BFB reads +0x04/+0x00
# (0x00A86F48/0x00A86F44); FUN_00765080 @0x007660B9 reads +0x08
# (0x00A86F4C).  Rows 0..4 form the proven 0x10-stride extent; row 5 is a
# different structure (first dword 0x346D, not the 1.88e-41 filler that would
# continue the table).
CLASS12_SOURCE_TABLE_BASE = 0x00AEC624
CLASS12_HOST_TABLE_BASE = 0x00A86F44
CLASS12_TABLE_STRIDE = 0x10
CLASS12_TABLE_ROWS = 5
CLASS12_CONSUMER_SITES = {
    "source": "0x0066C160 @0x0066C32C (row+0x04) and @0x0066C40B (row+0x00); "
              "0x0076CCF0 @0x0076DD29 (row+0x08)",
    "host": "0x00664950 @0x00664B1C (row+0x04) and @0x00664BFB (row+0x00); "
            "0x00765080 @0x007660B9 (row+0x08)",
    "constructor": "both dispatch tables carry case 0; no runtime object is built",
}

# ---------------------------------------------------------------------------
# Class 3: the 0x228-byte mortar profile table.
# ---------------------------------------------------------------------------
# Source row base 0x00A9D3B0, stride 0x228:
#   FUN_005C4560 @0x005C458B reads row+0x1C (0x00A9D3CC) as an ammo index,
#   @0x005C46CC row+0x18, @0x005C46F7 row+0x20, @0x005C476A row+0xE4,
#   @0x005C4772/+0x005C4723 row+0xEC/+0xF0.
#   FUN_005C3CD0 @0x005C3D06/+0x005C3CB4 reads the (id, float) list starting
#   at 0x00A9D3CC (row+0x1C), stride 8, until zero.
#   FUN_005C3240 @0x005C3324 reads row+0x20 floats; FUN_005C4380 @0x005C439B
#   reads row+0x08 (the Name index).
#   FUN_0070B5E0 @0x0070B68F and FUN_006DD9D0 @0x006DDA9C read row+0xE4.
# Host row base 0x00ADDBE0, stride 0x150:
#   FUN_005BE250 mirrors FUN_005C4560; FUN_005BDB80 @0x005BDBA0 reads row+0x0C
#   through the stored object id; FUN_00765080 case 3 calls FUN_005BE250.
CLASS3_SOURCE_ROW_BASE = 0x00A9D3B0
CLASS3_HOST_ROW_BASE = 0x00ADDBE0
CLASS3_SOURCE_STRIDE = 0x228
CLASS3_HOST_STRIDE = 0x150
# Native row array extents proven by the two key-scan bounds:
#   host   FUN_005bd3a0 starts at 0x00ADDBE4 and stops at 0x00ADEA54
#          = row0 + 4 + 11*0x150 (11 rows [0xADDBE0,0xADEA50));
#   source FUN_005c36a0/FUN_005d7360 stop at 0x00A9E2CC
#          = row0 + 4 + 7*0x228 (7 rows [0xA9D3B0,0xA9E2C8)).
# The next host structure begins at 0xADEA50; its field reads are not part of
# the profile table.
CLASS3_SOURCE_ROW_COUNT = 7
CLASS3_HOST_ROW_COUNT = 11
CLASS3_HOST_ROW_BYTES = 0x150
CLASS3_SOURCE_ROW_BYTES = 0x228
CLASS3_SELF_ID_OFFSET = 0x00
CLASS3_STREAM_KEY_OFFSET = 0x04
CLASS3_NAME_INDEX_OFFSET = 0x08
CLASS3_TYPE_OFFSET = 0x0C
CLASS3_COUNT_OFFSET = 0x18
CLASS3_LIST_OFFSET = 0x1C
CLASS3_LIST_STRIDE = 0x08
CLASS3_LIST_MAX = 24
CLASS3_EMBEDDED_NAME_OFFSET = 0x101
CLASS3_E4_OFFSET = 0xE4
CLASS3_EC_OFFSET = 0xEC
CLASS3_TRAILING_OFFSET = 0xDC
# The class-3 station descriptor carries the profile identity in a pack as
# 0x4D000000|source_profile_id; the standalone union installer replaces it with
# the dense union row after every pack's profiles are registered.  A value below
# CLASS3_HOST_ROW_COUNT is a native profile index and is never rewritten.
CLASS3_PROFILE_REFERENCE_BASE = 0x4D000000
CLASS3_PROFILE_REFERENCE_MASK = 0x00FFFFFF
CLASS3_DESCRIPTOR_PAYLOAD_OFFSET = 0x0E
# Private stream keys must not collide with any native key (all captured native
# keys are < 0x30) or with another private row.  They are compared as signed
# 16-bit values by FUN_005bd3a0, so the allocation stays inside 0x4000..0x7FFF.
CLASS3_PRIVATE_STREAM_KEY_START = 0x4000
CLASS3_PRIVATE_STREAM_KEY_LIMIT = 0x7FFF
CLASS3_CONSUMER_SITES = {
    "source_ballistics": "0x005C4560 (mirrored by host 0x005BE250)",
    "source_list": "0x005C3CD0 @0x005C3D06 (member set from the id list)",
    "source_float_list": "0x005C3240 @0x005C3324 (row+0x20+8n, row+0xDC)",
    "source_name": "0x005C4380 @0x005C439B (row+0x08 Name index)",
    "source_weight": "0x0070B5E0 @0x0070B68F and 0x006DD9D0 @0x006DDA9C (row+0xE4)",
    "host_type": "0x005BDB80 @0x005BDBA0 (row+0x0C)",
    "host_ballistics": "0x005BE250 called from host 0x00765080 case 3",
}

# The class-3 profile list entries are Ammo row indexes.  The two Ammo tables
# and the subtable each profile's first ammo row reaches:
#   source FUN_005C4560: 0x00C047F0 stride 0x6C; row+0x14 -> 0x00AF1898
#   host   FUN_005BE250: 0x00C02940 stride 0x6C; row+0x14 -> 0x00ADAE08
CLASS3_SOURCE_AMMO_BASE = 0x00C047F0
CLASS3_HOST_AMMO_BASE = 0x00C02940
CLASS3_AMMO_STRIDE = 0x6C
CLASS3_HOST_AMMO_ROWS = 593          # native rows 0..592; private ids start at 596
CLASS3_SOURCE_AMMO_SUBTABLE_BASE = 0x00AF1898
CLASS3_HOST_AMMO_SUBTABLE_BASE = 0x00ADAE08
CLASS3_AMMO_SUBTABLE_STRIDE = 0x4C
CLASS3_HOST_AMMO_DESCRIPTOR_ROWS = 40  # native 0x4C rows read as Ammo +0x14
CLASS3_AMMO_READ_OFFSETS = (
    0x14,  # index into the 0x4C subtable; its first DWORD is compared
    0x2C,  # float operand
    0x48,  # index of another ammo row whose +0x2C float is read
    0x4C,  # integer multiplier
)


def _u32(buf: bytes, offset: int) -> int:
    return struct.unpack_from("<I", buf, offset)[0]


def _f32(buf: bytes, offset: int) -> float:
    return struct.unpack_from("<f", buf, offset)[0]


def _f32_bits(buf: bytes, offset: int) -> int:
    return struct.unpack_from("<I", buf, offset)[0]


def _read(image: Any, va: int, size: int) -> bytes:
    data = image.read(va, size)
    if len(data) != size:
        raise ValueError(f"read at 0x{va:08X} returned {len(data)} of {size} bytes")
    return data


# ---------------------------------------------------------------------------
# Class 5
# ---------------------------------------------------------------------------

def class5_consumer_view(image: Any, index: int, source: bool) -> Dict[str, Any]:
    """One pool row plus everything the captured class-5 consumers read."""
    pool_base = CLASS5_SOURCE_POOL_BASE if source else CLASS5_HOST_POOL_BASE
    pool_rows = CLASS5_SOURCE_POOL_ROWS if source else CLASS5_HOST_POOL_ROWS
    if isinstance(index, bool) or not isinstance(index, int):
        raise ValueError("class-5 pool index is not an integer")
    if not 0 <= index < pool_rows:
        raise ValueError(
            f"class-5 pool index {index} outside the proven 0..{pool_rows - 1} extent")
    pool = _read(image, pool_base + index * CLASS5_POOL_STRIDE, CLASS5_POOL_STRIDE)
    pool_key = _u32(pool, 0x00)
    projectile_base = (CLASS5_SOURCE_PROJECTILE_BASE if source
                       else CLASS5_HOST_PROJECTILE_BASE)
    projectile = _read(image, projectile_base + pool_key * CLASS5_PROJECTILE_STRIDE,
                       CLASS5_PROJECTILE_STRIDE)
    projectile_value = _u32(projectile, 0x00)
    projectile_tail = _u32(projectile, 0x1C)
    effect_base = CLASS5_SOURCE_EFFECT_BASE if source else CLASS5_HOST_EFFECT_BASE
    effect = _read(image, effect_base + projectile_value * CLASS5_EFFECT_STRIDE,
                   CLASS5_EFFECT_STRIDE)
    return {
        "pool_index": index,
        "pool_row_hex": pool.hex(),
        "pool_key_u32": pool_key,
        "pool_effect_scalar_u32": _f32_bits(pool, 0x04),
        "pool_effect_scalar_f32": _f32(pool, 0x04),
        "pool_rate_u32": _f32_bits(pool, 0x08),
        "pool_rate_f32": _f32(pool, 0x08),
        "pool_count_factor_u32": _u32(pool, 0x0C),
        "pool_count_u32": _u32(pool, 0x10),
        "pool_aux_u32": _u32(pool, 0x14),
        "pool_title_local_id_u32": _u32(pool, 0x28),
        "projectile_index": pool_key,
        "projectile_row_hex": projectile.hex(),
        "projectile_value_u32": projectile_value,
        "projectile_tail_u32": projectile_tail,
        "effect_flag_byte": effect[0],
        "effect_row_hex": effect.hex(),
    }


def class5_signature(view: Dict[str, Any]) -> Tuple[int, ...]:
    """The values every captured class-5 consumer can observe.

    ``pool_key``/``projectile_value`` themselves are title-local ids; the
    consumers use them only to reach the rows they name, so the compared value
    is the row content (non-zero and the effect flag), not the id number.
    """
    return (
        view["pool_effect_scalar_u32"],
        view["pool_rate_u32"],
        view["pool_count_factor_u32"],
        view["pool_count_u32"],
        view["pool_aux_u32"],
        1 if view["projectile_value_u32"] else 0,
        1 if view["projectile_tail_u32"] else 0,
        view["effect_flag_byte"],
    )


def _class5_sound_entry(image: Any, base: int, sound_id: int) -> bytes:
    return _read(image, base + sound_id * CLASS5_SOUND_ENTRY_STRIDE,
                 CLASS5_SOUND_ENTRY_STRIDE)


def _class5_sound_name(entry: bytes) -> Optional[str]:
    """The NUL-terminated sound-definition name at the entry start.

    ``None`` means the entry has no usable name (no terminator inside the
    name window, an empty name, or non-printable bytes); a caller must treat
    that id as having no cross-title sound identity, never as anonymous-equal.
    """
    window = entry[:CLASS5_SOUND_NAME_BYTES]
    terminator = window.find(b"\x00")
    if terminator <= 0:
        return None
    name = window[:terminator]
    if any(byte < 0x20 or byte > 0x7E for byte in name):
        return None
    return name.decode("ascii")


def load_private_sound_authority(document: Any) -> Dict[int, Dict[str, Any]]:
    """Read one run's ``aio.sound-private-identity.v1`` document into a map.

    The document is the export owner's product, so this loader only reads what
    that document actually carries (``source_resource_id``, ``definition_name``,
    ``private_definition_name``, ``private_definition_id``).  It does not ask for
    row parameters the export does not publish, and it does not compare the
    private name with an unsuffixed original name: a conflict group is the
    export's business, and this map is keyed by the source definition id.

    A duplicated source id is an input error, never a silent last-wins.
    """
    if not isinstance(document, dict):
        raise ValueError("sound private identity document is not an object")
    if document.get("schema") != "aio.sound-private-identity.v1":
        raise ValueError(
            "sound private identity document is not aio.sound-private-identity.v1")
    definitions = document.get("definitions")
    if not isinstance(definitions, list):
        raise ValueError("sound private identity document carries no definitions array")
    authority: Dict[int, Dict[str, Any]] = {}
    for entry in definitions:
        if not isinstance(entry, dict):
            raise ValueError("sound private identity definitions must be objects")
        source_id = entry.get("source_resource_id")
        if isinstance(source_id, bool) or not isinstance(source_id, int):
            raise ValueError(
                "sound private identity definition carries no integer "
                "source_resource_id")
        if source_id in authority:
            raise ValueError(
                f"sound private identity declares source definition id {source_id} "
                "more than once")
        authority[source_id] = entry
    return authority


def private_sound_identity_reasons(source: Any, source_sound_id: int,
                                   entry: Optional[Dict[str, Any]]) -> List[str]:
    """Why one source definition id cannot be bound to its private id.

    Every check is against the real source sound-definition table and the
    export's own id rule (``0x800 + source index``).  A caller that supplied the
    authority must treat a nonempty result as an explicit failure: substituting a
    same-name host row here would silently play the host's definition instead of
    the shipped one.
    """
    reasons: List[str] = []
    if entry is None:
        reasons.append(
            f"source sound definition id {source_sound_id} is not in this run's "
            "private sound export")
        return reasons
    private_id = entry.get("private_definition_id")
    if isinstance(private_id, bool) or not isinstance(private_id, int):
        reasons.append(
            f"private definition id for source sound id {source_sound_id} is not "
            "an integer")
        return reasons
    expected = CLASS5_SOUND_PRIVATE_ID_BASE + source_sound_id
    if private_id != expected:
        reasons.append(
            f"private definition id {private_id} for source sound id "
            f"{source_sound_id} is not 0x{expected:04X} (0x800 + source index)")
    if not (CLASS5_SOUND_PRIVATE_ID_BASE + CLASS5_SOUND_PRIVATE_SOURCE_ID_MIN
            <= private_id
            <= CLASS5_SOUND_PRIVATE_ID_BASE + CLASS5_SOUND_PRIVATE_SOURCE_ID_MAX):
        reasons.append(
            f"private definition id {private_id} is outside the private range "
            f"0x{CLASS5_SOUND_PRIVATE_ID_BASE + CLASS5_SOUND_PRIVATE_SOURCE_ID_MIN:04X}"
            f"..0x{CLASS5_SOUND_PRIVATE_ID_BASE + CLASS5_SOUND_PRIVATE_SOURCE_ID_MAX:04X}")
    claimed_name = entry.get("definition_name")
    try:
        source_entry = _class5_sound_entry(
            source, CLASS5_SOURCE_SOUND_TABLE_BASE, source_sound_id)
        source_name = _class5_sound_name(source_entry)
    except ValueError as exc:
        reasons.append(f"source sound definition row unreadable: {exc}")
        source_name = None
    if source_name is None:
        reasons.append(
            f"source sound definition id {source_sound_id} names no usable "
            "definition")
    elif claimed_name != source_name:
        reasons.append(
            f"private sound export names source definition id {source_sound_id} "
            f"{claimed_name!r} but the source table names it {source_name!r}")
    private_name = entry.get("private_definition_name")
    if not isinstance(private_name, str) or not private_name:
        reasons.append(
            f"private sound export carries no private definition name for source "
            f"definition id {source_sound_id}")
    else:
        if not private_name.startswith(CLASS5_SOUND_PRIVATE_NAME_PREFIX):
            reasons.append(
                f"private definition name {private_name!r} does not carry the "
                f"{CLASS5_SOUND_PRIVATE_NAME_PREFIX!r} prefix")
        if len(private_name) >= CLASS5_SOUND_PRIVATE_NAME_BYTES:
            reasons.append(
                f"private definition name {private_name!r} does not fit the "
                f"{CLASS5_SOUND_PRIVATE_NAME_BYTES}-byte definition name window")
    return reasons


def class5_sound_identity(source: Any, host: Any, source_sound_id: int
                          ) -> Dict[str, Any]:
    """Resolve one source pool-row sound definition id into the host domain.

    The captured consumer (source ``FUN_00790610`` @0x007909F1, host
    ``FUN_00788B70`` @0x00788F5A) loads the pool row's ``+0x28`` into ECX and
    calls the fastcall sound-packet wrapper (source ``FUN_006D31F0`` / host
    ``FUN_006CAE60``).  Both wrappers begin with ``if (id != 0)``: id 0 is the
    no-sound sentinel and neither a packet nor a playback is constructed.

    A nonzero id indexes the title-local 0x54-byte sound-definition table
    (source ``0x00D47AE4`` bounded by ``0x4E9``; host ``0x00E24E24`` bounded by
    ``0x4EF``).  The entry's leading NUL-terminated text names the sound
    definition; that name, not the row number, is the content identity.  The
    host id is selected only when exactly one host entry carries the same name
    (or, for a duplicated name, exactly one duplicate has byte-identical
    consumer fields ``+0x3C..+0x4F``).  Otherwise the row is blocked -- the
    source id is never copied raw and a same-number host row is never assumed.
    """
    result: Dict[str, Any] = {
        "schema": CLASS5_SOUND_IDENTITY_SCHEMA,
        "status": CLASS5_SOUND_STATUS_BLOCKED,
        "source_sound_id": source_sound_id,
        "host_sound_id": None,
        "sound_name": None,
        "source_entry_hex": None,
        "host_entry_hex": None,
        "zero_semantics": (
            "id 0 is the no-sound sentinel: FUN_006CAE60/FUN_006D31F0 return "
            "before constructing a Packet_Sound when the ECX id is zero"),
        "consumer_sites": {
            "source_dispatch": CLASS5_CONSUMER_SITES["source_sound"],
            "host_dispatch": CLASS5_CONSUMER_SITES["host_sound"],
        },
        "source_table": {
            "base_va": "0x%08X" % CLASS5_SOURCE_SOUND_TABLE_BASE,
            "stride": CLASS5_SOUND_ENTRY_STRIDE,
            "last_id": CLASS5_SOURCE_SOUND_LIMIT,
        },
        "host_table": {
            "base_va": "0x%08X" % CLASS5_HOST_SOUND_TABLE_BASE,
            "stride": CLASS5_SOUND_ENTRY_STRIDE,
            "last_id": CLASS5_HOST_SOUND_LIMIT,
        },
        "unresolved_reasons": [],
    }
    reasons: List[str] = result["unresolved_reasons"]
    if isinstance(source_sound_id, bool) or not isinstance(source_sound_id, int):
        reasons.append("source_sound_id_not_an_integer")
        return result
    if source_sound_id < 0:
        reasons.append("source_sound_id_negative")
        return result
    if source_sound_id == 0:
        result["status"] = CLASS5_SOUND_STATUS_SILENT
        result["host_sound_id"] = 0
        return result
    if source_sound_id > CLASS5_SOURCE_SOUND_LIMIT:
        reasons.append(
            f"source_sound_id {source_sound_id} outside the proven 0.."
            f"{CLASS5_SOURCE_SOUND_LIMIT} sound-definition table")
        return result
    try:
        source_entry = _class5_sound_entry(
            source, CLASS5_SOURCE_SOUND_TABLE_BASE, source_sound_id)
    except ValueError as exc:
        reasons.append(f"source_sound_entry_unreadable: {exc}")
        return result
    result["source_entry_hex"] = source_entry.hex()
    name = _class5_sound_name(source_entry)
    if name is None:
        reasons.append(
            f"source_sound_id {source_sound_id} names no usable definition "
            f"(entry has no printable NUL-terminated name)")
        return result
    result["sound_name"] = name
    if host is None:
        reasons.append(
            "host_image_missing: the host sound-definition table is required to "
            "resolve the source sound name")
        return result
    matches: List[int] = []
    for host_id in range(CLASS5_HOST_SOUND_LIMIT + 1):
        try:
            host_entry = _class5_sound_entry(
                host, CLASS5_HOST_SOUND_TABLE_BASE, host_id)
        except ValueError as exc:
            reasons.append(
                f"host_sound_table_unreadable_at_id_{host_id}: {exc}")
            return result
        if _class5_sound_name(host_entry) == name:
            matches.append(host_id)
    if not matches:
        reasons.append(
            f"no_host_sound_definition_named_{name!r}: the name is not in the "
            f"host table, so the source sound id {source_sound_id} has no host "
            f"identity")
        return result
    selected = matches
    if len(matches) > 1:
        # A duplicated name is disambiguated only by the definition fields the
        # captured host consumer reads; the +0x50 link is title-local and is
        # not part of the comparison.
        by_fields = [host_id for host_id in matches
                     if _class5_sound_entry(
                         host, CLASS5_HOST_SOUND_TABLE_BASE,
                         host_id)[0x3C:0x50] == source_entry[0x3C:0x50]]
        if len(by_fields) != 1:
            reasons.append(
                f"ambiguous_host_sound_name_{name!r}: {len(matches)} host "
                f"entries share the name and {len(by_fields)} share its "
                f"consumer fields")
            return result
        selected = by_fields
        result["disambiguated_by_entry_fields"] = True
    host_id = selected[0]
    host_entry = _class5_sound_entry(
        host, CLASS5_HOST_SOUND_TABLE_BASE, host_id)
    result.update({
        "status": CLASS5_SOUND_STATUS_RESOLVED,
        "host_sound_id": host_id,
        "host_entry_hex": host_entry.hex(),
        "host_sound_name": _class5_sound_name(host_entry),
        "host_match_count": len(matches),
        "entry_field_differences": [
            {"offset": offset,
             "source_u32": _u32(source_entry, offset),
             "host_u32": _u32(host_entry, offset)}
            for offset in range(0x30, CLASS5_SOUND_ENTRY_STRIDE, 4)
            if _u32(source_entry, offset) != _u32(host_entry, offset)],
        "note": (
            "the sound-definition name is the cross-title identity; the host "
            "entry (with the host's own tuning fields) is selected by that "
            "name and the pool row +0x28 carries its id.  The source id is "
            "never copied raw: host id "
            f"{source_sound_id} would name a different definition here"),
    })
    return result


def class5_assign_private_pool_rows(identities: Sequence[Tuple[str, int]]
                                    ) -> List[Dict[str, Any]]:
    """Deterministic (source_title, source_pool_index) -> union pool row.

    Private pool rows are appended after the 20 native host pool rows in
    identity-sorted order.  Both the offline producer and the runtime module
    apply this order, so a pack's declared preview equals the installed row when
    the same rows are registered.  There is no stream key or save key here: the
    pool index is the station descriptor payload and is rewritten to the union
    row by the loader.
    """
    assigned: List[Dict[str, Any]] = []
    for ordinal, (title, pool_index) in enumerate(sorted(identities)):
        assigned.append({
            "source_title": title,
            "source_pool_index": int(pool_index),
            "union_pool_row": CLASS5_HOST_POOL_ROWS + ordinal,
        })
    return assigned


def class5_convert_pool_row(source: Any, source_pool_index: int,
                            prepared_union_row: int,
                            source_grenade_id: Optional[int] = None,
                            host: Any = None,
                            private_sound_authority: Optional[
                                Dict[int, Dict[str, Any]]] = None
                            ) -> Dict[str, Any]:
    """Convert one source class-5 pool row into a host-layout private row.

    The host and source pool rows share the 0x30 physical stride with a 0x2C
    logical row (the +0x2C dword is the next physical row's prefix and is never
    read by a captured consumer).  Every consumer-visible scalar at +0x04..+0x27
    is copied bit-for-bit.  Two title-local identities are rewritten:

    * ``+0x00`` -- the source Grenade row index becomes
      ``0x48000000|source_grenade_id`` so the Grenade table union binds it to
      the installed row; that keeps the captured effect path
      (pool +0x00 -> Grenade payload +0x00 -> class table byte -> x2 branch)
      tied to the converted source projectile.
    * ``+0x28`` -- the source sound-definition index is resolved by the
      definition name through ``class5_sound_identity`` and replaced by the
      host sound-definition index.  Zero is the legal no-sound sentinel and
      stays zero.  A source id with no unique host definition blocks the row;
      the source number is never copied raw.

    ``host`` is required for any nonzero ``+0x28`` (the host sound table is the
    only place the target id exists).
    """
    result: Dict[str, Any] = {
        "schema": "aio.cmx2.class5-pool-row-conversion.v1",
        "source_pool_index": source_pool_index,
        "prepared_union_row": prepared_union_row,
        "ok": False,
        "unresolved_reasons": [],
        "row_hex": None,
        "source_row_hex": None,
        "source_grenade_id": None,
        "sound_identity": None,
    }
    reasons: List[str] = result["unresolved_reasons"]
    if isinstance(source_pool_index, bool) or not isinstance(source_pool_index, int):
        reasons.append("source pool index is not an integer")
        return result
    if not 0 <= source_pool_index < CLASS5_SOURCE_POOL_ROWS:
        reasons.append(
            f"source pool index {source_pool_index} outside the proven 0.."
            f"{CLASS5_SOURCE_POOL_ROWS - 1} rows")
        return result
    if not 0 <= prepared_union_row:
        reasons.append("prepared union pool row is negative")
        return result
    try:
        raw = _read(source, CLASS5_SOURCE_POOL_BASE + source_pool_index * CLASS5_POOL_STRIDE,
                    CLASS5_POOL_STRIDE)
    except ValueError as exc:
        reasons.append(f"source pool row unreadable: {exc}")
        return result
    logical = raw[:0x2C]
    grenade_id = _u32(logical, 0x00)
    if grenade_id == 0:
        reasons.append(
            "source pool row +0x00 is zero; the native sentinel encoding names "
            "no projectile row, so no identity can be bound")
        return result
    if source_grenade_id is not None and grenade_id != source_grenade_id:
        reasons.append(
            f"source pool row +0x00 is {grenade_id}, not the expected Grenade "
            f"row id {source_grenade_id}")
        return result
    sound = None
    source_sound_id = _u32(logical, 0x28)
    if private_sound_authority is not None and source_sound_id:
        # This run ships the definition, so the row carries that run's private
        # definition id.  The host table is not consulted and a same-named host
        # row is never substituted; a source id the export does not cover blocks
        # the row.
        entry = private_sound_authority.get(source_sound_id)
        identity_reasons = private_sound_identity_reasons(
            source, source_sound_id, entry)
        if identity_reasons:
            reasons.extend(
                "private_sound_definition_identity_invalid: " + reason
                for reason in identity_reasons)
            return result
        sound = {
            "schema": CLASS5_SOUND_IDENTITY_SCHEMA,
            "status": CLASS5_SOUND_STATUS_PRIVATE,
            "source_sound_id": source_sound_id,
            "host_sound_id": None,
            "sound_name": entry.get("definition_name"),
            "private_definition_id": int(entry["private_definition_id"]),
            "private_definition_name": entry.get("private_definition_name"),
            "zero_semantics": (
                "id 0 is the no-sound sentinel: FUN_006CAE60/FUN_006D31F0 "
                "return before constructing a Packet_Sound when the ECX id is "
                "zero"),
            "identity": ("the same-run private sound export assigns this source "
                         "definition id its private id; the pool row carries "
                         "that id, never the source index and never a same-name "
                         "host definition"),
        }
    else:
        sound = class5_sound_identity(source, host, source_sound_id)
    result["sound_identity"] = sound
    if sound["status"] == CLASS5_SOUND_STATUS_BLOCKED:
        reasons.extend(sound.get("unresolved_reasons") or
                       ["class5_sound_identity_unresolved"])
        return result
    converted = bytearray(logical)
    reference = CLASS5_GRENADE_REFERENCE_BASE | grenade_id
    converted[0:4] = reference.to_bytes(4, "little")
    rewritten_fields: List[Dict[str, Any]] = [{
        "offset": 0x00,
        "source_value_u32": grenade_id,
        "install_tag_u32": reference,
        "rule": (
            "a title-local Grenade row index is replaced by "
            "0x48000000|source_grenade_id; the Grenade table union binds the "
            "tag to the installed row (native host row or appended private "
            "row), so the projectile payload and its class/effect row are the "
            "converted source identity"),
    }]
    if sound["status"] == CLASS5_SOUND_STATUS_RESOLVED:
        host_sound_id = int(sound["host_sound_id"])
        converted[0x28:0x2C] = host_sound_id.to_bytes(4, "little")
        rewritten_fields.append({
            "offset": 0x28,
            "source_value_u32": int(sound["source_sound_id"]),
            "install_value_u32": host_sound_id,
            "rule": (
                "a title-local sound-definition index is replaced by the host "
                "index whose 0x54-byte definition entry carries the same "
                "NUL-terminated name; the host id is never assumed equal to "
                "the source id and zero is the no-sound sentinel"),
        })
    elif sound["status"] == CLASS5_SOUND_STATUS_PRIVATE:
        private_id = int(sound["private_definition_id"])
        converted[0x28:0x2C] = private_id.to_bytes(4, "little")
        rewritten_fields.append({
            "offset": 0x28,
            "source_value_u32": int(sound["source_sound_id"]),
            "install_value_u32": private_id,
            "private_definition_id": private_id,
            "private_definition_name": sound.get("private_definition_name"),
            "rule": (
                "a title-local sound-definition index is replaced by the private "
                "definition id this run's export assigned it (0x800 + source "
                "index); the source id is never installed and no same-name host "
                "definition is substituted; zero is the no-sound sentinel"),
        })
    result.update({
        "ok": not reasons,
        "row_hex": bytes(converted).hex(),
        "source_row_hex": logical.hex(),
        "source_grenade_id": grenade_id,
        "grenade_reference_tag": reference,
        "row_bytes": 0x2C,
        "physical_stride": CLASS5_POOL_STRIDE,
        "physical_prefix_rule": (
            "the 0x30 physical stride carries its own u32 prefix at consumer-4; "
            "only the 0x2C consumer fields are part of this row and +0x2C is the "
            "next row's prefix, never a field"),
        "fields": {
            "effect_scalar_f32": _f32(logical, 0x04),
            "rate_f32": _f32(logical, 0x08),
            "count_factor_u32": _u32(logical, 0x0C),
            "count_u32": _u32(logical, 0x10),
            "multiplier_u32": _u32(logical, 0x14),
            "duration_u32": _u32(logical, 0x18),
            "gate_flag_u8": logical[0x1C],
            "spread_base_f32": _f32(logical, 0x20),
            "spread_degrees_f32": _f32(logical, 0x24),
            "source_sound_id_u32": _u32(logical, 0x28),
            "host_sound_id_u32": sound.get("host_sound_id"),
            "private_definition_id_u32": sound.get("private_definition_id"),
        },
        "sound_identity": sound,
        "rewritten_fields": rewritten_fields,
        "copied_fields": [
            {"offset": offset, "name": name}
            for offset, name in sorted(CLASS5_POOL_FIELD_NAMES.items())
            if offset not in (0x00, 0x28)
        ],
        "unresolved_fields": [],
        "consumer_sites": CLASS5_CONSUMER_SITES,
    })
    return result


def class5_pool_indices_from_descriptor_rows(
        descriptor_ids: Sequence[int],
        descriptor_rows: Dict[int, bytes]
        ) -> Tuple[List[Tuple[int, int]], List[str]]:
    """The class-5 descriptor -> source pool index pairs, validated once.

    The same id-first 0x1C row checks the pool document builder used are applied
    here, so a demand pass and a conversion pass cannot disagree about which
    descriptors name a pool row or which row they name.  Returns
    ``(candidates, reasons)`` with ``candidates`` as ``(descriptor_id,
    pool_index)`` in descriptor-id order.
    """
    reasons: List[str] = []
    candidates: List[Tuple[int, int]] = []
    for descriptor_id in sorted(set(int(value) for value in descriptor_ids)):
        raw = descriptor_rows.get(descriptor_id)
        if raw is None or len(raw) != 0x1C:
            reasons.append(
                f"descriptor {descriptor_id}: source row missing or not 0x1C bytes")
            continue
        row_id = _u32(raw, 0x00)
        category = _u32(raw, 0x04)
        payload = _u32(raw, 0x12)
        if row_id != descriptor_id:
            reasons.append(
                f"descriptor {descriptor_id}: id-first row carries id {row_id}")
            continue
        if category != 5:
            reasons.append(f"descriptor {descriptor_id}: class {category} is not 5")
            continue
        if payload & 0xFFFF0000:
            reasons.append(
                f"descriptor {descriptor_id}: payload dword {payload:#010x} has a "
                f"nonzero high half; the host dispatch multiplies the full dword by "
                f"0x30, so the index cannot be truncated")
            continue
        if not 0 <= payload < CLASS5_SOURCE_POOL_ROWS:
            reasons.append(
                f"descriptor {descriptor_id}: payload {payload} is outside the "
                f"proven source pool rows 0..{CLASS5_SOURCE_POOL_ROWS - 1}")
            continue
        candidates.append((descriptor_id, payload))
    return candidates, reasons


def class5_pool_references(source: Any, pool_indices: Sequence[int]
                           ) -> List[Dict[str, Any]]:
    """Read one source pool row's two title-local identities, without a host.

    Returns ``{source_pool_index, source_grenade_id, source_sound_id}`` for each
    unique index, in index order, from the same 0x30-stride / 0x2C-logical read
    ``class5_convert_pool_row`` uses.  ``source_sound_id`` may be the legal zero
    no-sound sentinel.  No host image is consulted: this is the early material a
    Grenade row and a sound export need before any conversion exists.
    """
    references: List[Dict[str, Any]] = []
    for pool_index in sorted({int(value) for value in pool_indices}):
        if not 0 <= pool_index < CLASS5_SOURCE_POOL_ROWS:
            raise ValueError(
                f"source pool index {pool_index} outside the proven 0.."
                f"{CLASS5_SOURCE_POOL_ROWS - 1} rows")
        raw = _read(source,
                    CLASS5_SOURCE_POOL_BASE + pool_index * CLASS5_POOL_STRIDE,
                    CLASS5_POOL_STRIDE)
        logical = raw[:0x2C]
        references.append({
            "source_pool_index": pool_index,
            "source_grenade_id": _u32(logical, 0x00),
            "source_sound_id": _u32(logical, 0x28),
        })
    return references


def build_class5_pool_document(source: Any, source_title: str,
                               descriptor_ids: Sequence[int],
                               descriptor_rows: Dict[int, bytes],
                               host: Any = None,
                               private_sound_authority: Optional[
                                   Dict[int, Dict[str, Any]]] = None
                               ) -> Dict[str, Any]:
    """Build the pack-side class-5 pool document for the demanded descriptors.

    ``descriptor_ids``/``descriptor_rows`` come from the same source extent the
    station producer reads (id-first 28-byte rows).  Every descriptor whose
    class is 5 contributes its payload DWORD as a source pool index; the pool row
    at that index is converted with ``class5_convert_pool_row`` and gets a
    deterministic union pool row (native 20 + sorted index).  Each pool row's
    sound-definition id is resolved either to the host name-equivalent id (the
    standalone path, which needs the host image) or, when
    ``private_sound_authority`` is supplied, to that run's private definition id
    from the same export, which never reads the host sound table.  The result is
    the document
    ``GrenadeClass5PoolUnion`` registers, plus the demanded source Grenade rows
    the pool rows name (so the Grenade conversion exports the projectile
    identities, not only the D38 slots' 1..4).
    """
    candidates, reasons = class5_pool_indices_from_descriptor_rows(
        descriptor_ids, descriptor_rows)

    identities = [(source_title, payload) for _, payload in candidates]
    assignments = class5_assign_private_pool_rows(identities)
    union_by_index = {entry["source_pool_index"]: entry["union_pool_row"]
                      for entry in assignments}
    pool_rows: List[Dict[str, Any]] = []
    converted_by_index: Dict[int, Dict[str, Any]] = {}
    for pool_index in sorted({payload for _, payload in candidates}):
        converted = class5_convert_pool_row(
            source, pool_index, union_by_index[pool_index], host=host,
            private_sound_authority=private_sound_authority)
        converted_by_index[pool_index] = converted
        if not converted.get("ok"):
            reasons.append(
                f"pool row {pool_index}: "
                + "; ".join(converted.get("unresolved_reasons") or []))
            continue
        pool_rows.append({
            "source_title": source_title,
            "source_pool_index": pool_index,
            "source_grenade_id": converted["source_grenade_id"],
            "grenade_reference_tag": converted["grenade_reference_tag"],
            "union_pool_row": union_by_index[pool_index],
            "row_hex": converted["row_hex"],
            "source_row_hex": converted["source_row_hex"],
            "fields": converted["fields"],
            "sound_identity": converted["sound_identity"],
            "rewritten_fields": converted["rewritten_fields"],
            "unresolved_fields": converted["unresolved_fields"],
        })

    descriptor_bindings = [{
        "source_title": source_title,
        "source_descriptor_id": descriptor_id,
        "source_pool_index": payload,
        "union_pool_row": union_by_index[payload],
        "pool_row_ok": bool(converted_by_index[payload].get("ok")),
    } for descriptor_id, payload in candidates]
    demanded_grenade_ids = sorted({row["source_grenade_id"] for row in pool_rows})
    return {
        "schema": "aio.cmx2.grenade-class5-pool.v1",
        "source_title": source_title,
        "producer": "convert_cmbs_grenade_class5_pool.py",
        "geometry": {
            "native_consumer_base": "0x00B8F454",
            "native_rows": CLASS5_HOST_POOL_ROWS,
            "stride": CLASS5_POOL_STRIDE,
            "row_bytes": 0x2C,
            "physical_prefix_rule": (
                "each 0x30 physical slot is [u32 prefix][0x2C logical row]; the "
                "captured consumers read +0x00..+0x28 of the logical row and the "
                "dword at consumer+0x2C is the next slot's prefix, never a field"),
            "source_native_consumer_base": "0x00B94C34",
            "source_native_rows": CLASS5_SOURCE_POOL_ROWS,
            "successor_structure": (
                "host 0x14-stride table at 0x00B8F814 read by FUN_00765080 "
                "@0x0076649B/0x007664C2; the pool cannot grow in place"),
        },
        "descriptor_bindings": descriptor_bindings,
        "pool_rows": pool_rows,
        "demanded_source_grenade_ids": demanded_grenade_ids,
        "sound_identity_policy": {
            "schema": CLASS5_SOUND_IDENTITY_SCHEMA,
            "statuses": [CLASS5_SOUND_STATUS_RESOLVED,
                         CLASS5_SOUND_STATUS_SILENT,
                         CLASS5_SOUND_STATUS_PRIVATE,
                         CLASS5_SOUND_STATUS_BLOCKED],
            "rule": (
                "pool +0x28 is a sound-definition index: 0 is the no-sound "
                "sentinel (the host/source packet wrapper returns before "
                "constructing a packet); a nonzero id is either resolved to the "
                "host id whose 0x54-byte definition entry carries the same "
                "NUL-terminated name, or -- when this run's private sound export "
                "is supplied explicitly -- carried as that export's private "
                "definition id (0x800 + source index), in which case the host "
                "table is not consulted and no host id is claimed.  A source id "
                "the supplied export does not cover blocks the row; an "
                "unresolved source id blocks the whole document; the source "
                "number is never copied raw"),
            "source_table": {
                "base_va": "0x%08X" % CLASS5_SOURCE_SOUND_TABLE_BASE,
                "last_id": CLASS5_SOURCE_SOUND_LIMIT,
                "stride": CLASS5_SOUND_ENTRY_STRIDE,
            },
            "host_table": {
                "base_va": "0x%08X" % CLASS5_HOST_SOUND_TABLE_BASE,
                "last_id": CLASS5_HOST_SOUND_LIMIT,
                "stride": CLASS5_SOUND_ENTRY_STRIDE,
            },
            "consumer_sites": {
                "source": CLASS5_CONSUMER_SITES["source_sound"],
                "host": CLASS5_CONSUMER_SITES["host_sound"],
            },
        },
        "refusal_reasons": reasons,
        "ok": not reasons,
        "scope": (
            "class-5 vehicle smoke/loadout pool rows converted from the source "
            "0x2C consumer row; +0x00 is a 0x48000000|source_grenade_id tag the "
            "Grenade union binds to the installed row, +0x28 is rewritten to "
            "either the host sound-definition id resolved by name or, under an "
            "explicit same-run private sound export, that export's private "
            "definition id (zero stays the no-sound sentinel), and every other "
            "consumer field is copied verbatim"),
        "runtime_ready": False,
    }


def resolve_class5(source: Any, host: Any, source_payload: int,
                   candidates: Sequence[Dict[str, Any]],
                   prepared_pool_row: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve a class-5 descriptor payload against host descriptor rows.

    ``candidates`` are actual host descriptor rows with ``class=5`` and equal
    22-byte payload outside the low 16 payload bits; each carries
    ``descriptor_id``, ``payload`` and ``payload_equal``.  The result names a
    host descriptor only when exactly one host pool profile is observationally
    identical and every candidate row for that profile has the equal payload.

    ``prepared_pool_row`` is the same-run class-5 conversion of this source
    pool row (``class5_convert_pool_row``).  No host native pool row is ever
    claimed reusable, even when the eight captured values match: the pool row's
    ``+0x00`` is a title-local Grenade row index, so a host native pool row
    reaches a host Grenade row whose identity, payload, class, Name entry and
    source asset were never shown to be this source row's.  Matching the effect
    scalar/rate/counts plus the projectile presence, tail and effect flag only
    proves the same x2 branch shape; it does not prove the projectile.  The
    private route installs the source pool row and binds its ``+0x00`` to the
    installed Grenade union row, so it is the only complete conversion; the row
    also carries the host sound-definition id resolved by definition name in
    ``+0x28`` (zero is the legal no-sound sentinel).  The candidate comparisons
    are still reported as evidence, each marked ``identity_unproven``.  Without
    ``prepared_pool_row`` the descriptor stays blocked with
    ``class5_pool_conversion_missing``.
    """
    result: Dict[str, Any] = {
        "schema": SCHEMA,
        "class": 5,
        "route": "class5_ammo_pool_consumer_domain",
        "source_payload": source_payload,
        "consumer_sites": CLASS5_CONSUMER_SITES,
        "native_reuse_ok": False,
        "private_row_required": False,
        "private_pool_row": None,
        "host_descriptor_id": None,
        "host_payload": None,
        "source_view": None,
        "candidate_comparisons": [],
        "unresolved_reason": None,
    }
    try:
        source_view = class5_consumer_view(source, source_payload, True)
    except ValueError as exc:
        result["unresolved_reason"] = f"source_pool_row_unreadable: {exc}"
        return result
    result["source_view"] = source_view
    source_sig = class5_signature(source_view)
    result["source_signature"] = list(source_sig)
    matched_by_payload: Dict[int, List[Dict[str, Any]]] = {}
    for candidate in candidates:
        payload = candidate.get("payload")
        descriptor_id = candidate.get("descriptor_id")
        comparison: Dict[str, Any] = {
            "host_descriptor_id": descriptor_id,
            "host_payload": payload,
            "payload_equal_outside_low16": bool(candidate.get("payload_equal")),
        }
        try:
            host_view = class5_consumer_view(host, int(payload), False)
        except (TypeError, ValueError) as exc:
            comparison["error"] = str(exc)
            result["candidate_comparisons"].append(comparison)
            continue
        host_sig = class5_signature(host_view)
        comparison["host_view"] = host_view
        comparison["host_signature"] = list(host_sig)
        comparison["matches"] = host_sig == source_sig and bool(
            candidate.get("payload_equal"))
        # A value match never proves the projectile identity: the compared
        # values are scalars/presence/effect-flag, not the Grenade row content
        # the pool row's +0x00 reaches.
        comparison["identity_unproven"] = True
        if not comparison["matches"]:
            comparison["differences"] = [
                {"slot": slot, "source": left, "host": right}
                for slot, (left, right) in enumerate(zip(source_sig, host_sig))
                if left != right]
        result["candidate_comparisons"].append(comparison)
        if comparison["matches"]:
            matched_by_payload.setdefault(int(payload), []).append(comparison)
    distinct_payloads = sorted(matched_by_payload)
    if len(distinct_payloads) == 1:
        result["value_matching_host_payloads"] = distinct_payloads
        result["value_match_note"] = (
            "the eight captured values match host pool row "
            f"{distinct_payloads[0]}, but that row's +0x00 is a host Grenade row "
            "index of unproven identity; a scalar/presence/effect-flag match is "
            "not a projectile equivalence, so no native row is claimed")
    elif len(distinct_payloads) > 1:
        result["value_matching_host_payloads"] = distinct_payloads
        result["unresolved_reason"] = (
            "multiple_host_profiles_match_the_consumer_signature: "
            + ",".join(str(value) for value in distinct_payloads))
    result["unresolved_reason"] = (
        "class5_projectile_identity_unproven: the host pool row's +0x00 is a "
        "title-local Grenade row index; the captured consumers prove only the "
        "effect scalar/counts and the projectile presence/tail/effect-flag, so "
        "a native row cannot be claimed as this source projectile")
    if prepared_pool_row is not None:
        result["private_pool_row"] = prepared_pool_row
        if prepared_pool_row.get("ok"):
            result["private_row_required"] = True
            result["unresolved_reason"] = (
                "no host native pool row reproduces every captured consumer "
                "value and the projectile identity; the source pool row is "
                "installed as a private union row whose +0x00 names the "
                "installed Grenade union row, preserving the source smoke "
                "effect and its x2 branch")
        else:
            result["unresolved_reason"] = (
                "private_class5_pool_row_not_convertible: "
                + "; ".join(prepared_pool_row.get("unresolved_reasons") or []))
    else:
        result["unresolved_reason"] += (
            "; class5_pool_conversion_missing: the same-run "
            "aio.cmx2.grenade-class5-pool.v1 document did not convert this pool "
            "index, so the descriptor stays blocked instead of falling back to "
            "a native row")
    return result


# ---------------------------------------------------------------------------
# Class 12
# ---------------------------------------------------------------------------

def class12_table_row(image: Any, index: int, source: bool) -> Dict[str, Any]:
    base = CLASS12_SOURCE_TABLE_BASE if source else CLASS12_HOST_TABLE_BASE
    if isinstance(index, bool) or not isinstance(index, int):
        raise ValueError("class-12 payload is not an integer")
    if not 0 <= index < CLASS12_TABLE_ROWS:
        raise ValueError(
            f"class-12 payload {index} outside the proven 0..{CLASS12_TABLE_ROWS - 1} rows")
    row = _read(image, base + index * CLASS12_TABLE_STRIDE, CLASS12_TABLE_STRIDE)
    return {
        "index": index,
        "row_hex": row.hex(),
        "f32": [_f32(row, 0x00), _f32(row, 0x04), _f32(row, 0x08)],
        "dword_c": _u32(row, 0x0C),
    }


def resolve_class12(source: Any, host: Any, source_payload: int,
                    candidates: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Resolve a class-12 payload against host descriptor rows.

    The host row at each candidate payload is compared *by content* with the
    source row at the source payload.  A host descriptor is reusable when its
    table row is byte-identical; when no host descriptor carries such a row but
    the host table row at the source payload is byte-identical, the payload can
    still be preserved by a private descriptor row whose payload is the source
    index.  That private row is the only route for the current CMBS row 62
    (source payload 1, host native descriptor payload 0).
    """
    result: Dict[str, Any] = {
        "schema": SCHEMA,
        "class": 12,
        "route": "class12_payload_table_consumer_domain",
        "source_payload": source_payload,
        "consumer_sites": CLASS12_CONSUMER_SITES,
        "native_reuse_ok": False,
        "private_row_required": False,
        "host_descriptor_id": None,
        "host_payload": None,
        "source_row": None,
        "candidate_comparisons": [],
        "unresolved_reason": None,
    }
    try:
        source_row = class12_table_row(source, source_payload, True)
    except ValueError as exc:
        result["unresolved_reason"] = f"source_payload_row_unreadable: {exc}"
        return result
    result["source_row"] = source_row
    table_equal_payloads: List[int] = []
    for candidate in candidates:
        payload = candidate.get("payload")
        descriptor_id = candidate.get("descriptor_id")
        comparison: Dict[str, Any] = {
            "host_descriptor_id": descriptor_id,
            "host_payload": payload,
            "payload_equal_outside_low16": bool(candidate.get("payload_equal")),
        }
        try:
            host_row = class12_table_row(host, int(payload), False)
        except (TypeError, ValueError) as exc:
            comparison["error"] = str(exc)
            result["candidate_comparisons"].append(comparison)
            continue
        comparison["host_row"] = host_row
        comparison["table_row_equal"] = host_row["row_hex"] == source_row["row_hex"]
        if comparison["table_row_equal"]:
            table_equal_payloads.append(int(payload))
        if comparison["table_row_equal"] and candidate.get("payload_equal"):
            result.update({
                "native_reuse_ok": True,
                "host_descriptor_id": descriptor_id,
                "host_payload": payload,
                "host_row": host_row,
                "selected_candidate_count": 1,
            })
            result["candidate_comparisons"].append(comparison)
            return result
        if not comparison["table_row_equal"]:
            comparison["differences"] = [
                {"offset": offset,
                 "source_byte": source_row["row_hex"][offset * 2:offset * 2 + 2],
                 "host_byte": host_row["row_hex"][offset * 2:offset * 2 + 2]}
                for offset in range(CLASS12_TABLE_STRIDE)
                if source_row["row_hex"][offset * 2:offset * 2 + 2]
                != host_row["row_hex"][offset * 2:offset * 2 + 2]]
        result["candidate_comparisons"].append(comparison)
    # No host descriptor carries an equal row at its own payload.  The private
    # route is valid only when the host table row at the source payload itself
    # is byte-identical: then installing the source payload verbatim preserves
    # every value a class-12 consumer reads.
    try:
        host_row_at_source = class12_table_row(host, source_payload, False)
    except ValueError as exc:
        result["unresolved_reason"] = f"host_source_payload_row_unreadable: {exc}"
        return result
    result["host_row_at_source_payload"] = host_row_at_source
    if host_row_at_source["row_hex"] == source_row["row_hex"]:
        result["private_row_required"] = True
        result["unresolved_reason"] = (
            "no_host_descriptor_carries_the_equal_table_row; a private descriptor "
            "row with the source payload can install this exact content")
    else:
        result["unresolved_reason"] = (
            "host_table_row_at_the_source_payload_differs; neither a native nor a "
            "private descriptor row can preserve the class-12 consumer values")
    return result


# ---------------------------------------------------------------------------
# Class 3
# ---------------------------------------------------------------------------

def _class3_row(image: Any, index: int, source: bool) -> bytes:
    base = CLASS3_SOURCE_ROW_BASE if source else CLASS3_HOST_ROW_BASE
    stride = CLASS3_SOURCE_STRIDE if source else CLASS3_HOST_STRIDE
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise ValueError("class-3 payload is not a non-negative integer")
    try:
        row = _read(image, base + index * stride, stride)
    except ValueError as exc:
        raise ValueError(f"class-3 row {index} unreadable: {exc}") from exc
    row_id = _u32(row, CLASS3_SELF_ID_OFFSET)
    if row_id != index:
        raise ValueError(
            f"class-3 row {index} self id is {row_id}; this is not a proven row")
    return row


def class3_profile(image: Any, index: int, source: bool,
                   ammo_map: Optional[Dict[int, int]]) -> Dict[str, Any]:
    """One class-3 profile row plus the ammo consumer view of its id list."""
    row = _class3_row(image, index, source)
    count = _u32(row, CLASS3_COUNT_OFFSET)
    ids: List[int] = []
    floats: List[int] = []
    for slot in range(CLASS3_LIST_MAX):
        offset = CLASS3_LIST_OFFSET + slot * 8
        value = _u32(row, offset)
        ids.append(value)
        floats.append(_f32_bits(row, offset + 4))
        if value == 0:
            break
    ammo_rows: List[Dict[str, Any]] = []
    ammo_base = CLASS3_SOURCE_AMMO_BASE if source else CLASS3_HOST_AMMO_BASE
    sub_base = (CLASS3_SOURCE_AMMO_SUBTABLE_BASE if source
                else CLASS3_HOST_AMMO_SUBTABLE_BASE)
    translated: List[Optional[int]] = []
    missing_ammo: List[int] = []
    for ammo_id in ids:
        if ammo_id == 0:
            translated.append(0)
            continue
        if source:
            host_id = ammo_map.get(ammo_id) if ammo_map is not None else None
            translated.append(host_id)
            read_id = ammo_id
            if host_id is None:
                missing_ammo.append(ammo_id)
                ammo_rows.append({"source_ammo_id": ammo_id, "crosswalk": None})
                continue
        else:
            # The host row already carries host ammo ids; no translation applies.
            host_id = ammo_id
            translated.append(host_id)
            read_id = host_id
        try:
            ammo_row = _read(image, ammo_base + int(read_id) * CLASS3_AMMO_STRIDE,
                             CLASS3_AMMO_STRIDE)
        except ValueError as exc:
            ammo_rows.append({"source_ammo_id": ammo_id, "host_ammo_id": host_id,
                              "error": str(exc)})
            continue
        sub_index = _u32(ammo_row, 0x14)
        try:
            sub_row = _read(image, sub_base + sub_index * CLASS3_AMMO_SUBTABLE_STRIDE,
                            CLASS3_AMMO_SUBTABLE_STRIDE)
            sub_value = _u32(sub_row, 0)
        except ValueError as exc:
            sub_value = None
            sub_error: Optional[str] = str(exc)
        else:
            sub_error = None
        second_index = _u32(ammo_row, 0x48)
        try:
            second_row = _read(image, ammo_base + second_index * CLASS3_AMMO_STRIDE,
                               CLASS3_AMMO_STRIDE)
            second_plus_2c = _f32_bits(second_row, 0x2C)
        except ValueError as exc:
            second_plus_2c = None
            second_error: Optional[str] = str(exc)
        else:
            second_error = None
        ammo_rows.append({
            "source_ammo_id": ammo_id,
            "host_ammo_id": host_id,
            "ammo_row_hex": ammo_row.hex(),
            "ammo_plus_14_u32": sub_index,
            "subtable_row_hex": sub_row.hex() if sub_value is not None else None,
            "subtable_plus_00_u32": sub_value,
            "subtable_error": sub_error,
            "ammo_plus_2c_u32": _f32_bits(ammo_row, 0x2C),
            "ammo_plus_48_u32": second_index,
            "second_ammo_plus_2c_u32": second_plus_2c,
            "second_ammo_error": second_error,
            "ammo_plus_4c_u32": _u32(ammo_row, 0x4C),
        })
    return {
        "row_index": index,
        "source": source,
        "row_hex": row.hex(),
        "row_id_u32": _u32(row, CLASS3_SELF_ID_OFFSET),
        "field_04_u32": _u32(row, 0x04),
        "name_index_u32": _u32(row, CLASS3_NAME_INDEX_OFFSET),
        "type_u32": _u32(row, CLASS3_TYPE_OFFSET),
        "field_10_u32": _u32(row, 0x10),
        "field_14_u32": _u32(row, 0x14),
        "count_u32": count,
        "list_ids": ids,
        "list_floats_u32": floats,
        "e4_u32": _f32_bits(row, CLASS3_E4_OFFSET),
        "e8_u32": _u32(row, 0xE8),
        "ec_u32": _u32(row, CLASS3_EC_OFFSET),
        "f0_u32": _u32(row, 0xF0),
        "trailing_dc_u32": _u32(row, CLASS3_TRAILING_OFFSET),
        "translated_ammo_ids": translated,
        "missing_ammo_ids": missing_ammo,
        "ammo_consumer_views": ammo_rows,
    }


def class3_ammo_slot_view(image: Any, index: int, source: bool = True,
                          ) -> Dict[str, Any]:
    """The Ammo dependency view of one class-3 profile row, no crosswalk needed.

    This reads the profile row's ``+0x18`` count and its ``(Ammo id, float)``
    list at ``+0x1C`` (stride 8, zero-terminated inside the 24 native slots)
    with the same offsets ``class3_profile`` uses, and stops there: it never
    reads an Ammo row, so the demand of a run can be collected before any
    same-run Ammo crosswalk exists.  ``source_ammo_id`` is the CMBS.Ammo row
    index the source consumer reads; it is a source identity, not a host index.
    """
    if index >= CLASS3_SOURCE_ROW_COUNT:
        raise ValueError(
            f"source profile id {index} is outside the proven "
            f"0..{CLASS3_SOURCE_ROW_COUNT - 1} rows")
    row = _class3_row(image, index, source)
    count = _u32(row, CLASS3_COUNT_OFFSET)
    slots: List[Dict[str, Any]] = []
    terminated = False
    for slot in range(CLASS3_LIST_MAX):
        offset = CLASS3_LIST_OFFSET + slot * CLASS3_LIST_STRIDE
        ammo_id = _u32(row, offset)
        if ammo_id == 0:
            terminated = True
            break
        bits = _f32_bits(row, offset + 4)
        slots.append({
            "slot": slot,
            "offset": offset,
            "source_ammo_id": ammo_id,
            "quantity_f32_bits": bits,
            "quantity": struct.unpack("<f", struct.pack("<I", bits))[0],
        })
    return {
        "row_index": index,
        "row_id_u32": _u32(row, CLASS3_SELF_ID_OFFSET),
        "source_stream_key_u32": _u32(row, CLASS3_STREAM_KEY_OFFSET),
        "source_name_index_u32": _u32(row, CLASS3_NAME_INDEX_OFFSET),
        "type_u32": _u32(row, CLASS3_TYPE_OFFSET),
        "count_u32": count,
        # The same row read already done above: the title-local sound-definition
        # id at +0xE8 is this profile's sound demand, so a caller that has the
        # Ammo view never needs a second table read to name it.
        "e8_u32": _u32(row, 0xE8),
        "slots": slots,
        "slot_count": len(slots),
        "terminated_inside_native_slots": terminated,
        "count_matches_slot_count": count == len(slots),
        "source_ammo_ids": sorted({slot["source_ammo_id"] for slot in slots}),
        "row_sha256": hashlib.sha256(row).hexdigest(),
        "row_hex": row.hex(),
        "row_bytes": CLASS3_SOURCE_ROW_BYTES if source else CLASS3_HOST_ROW_BYTES,
    }


def class3_embedded_name(row: bytes) -> Tuple[Optional[str], Optional[int]]:
    """Return the row-embedded NUL name at +0x101 and its terminator offset.

    Host FUN_005bd610 copies this title-local text verbatim from
    ``0x00ADDBE0 + index*0x150 + 0x101``; it is a display/support name, not an
    MDR asset lookup.  The name must terminate inside the 0x150-byte host row;
    an unterminated source string cannot be carried without truncation.
    """
    limit = min(len(row), CLASS3_HOST_ROW_BYTES)
    start = CLASS3_EMBEDDED_NAME_OFFSET
    if start >= limit:
        return None, None
    nul = row.find(b"\x00", start, limit)
    if nul < 0:
        return None, None
    return row[start:nul].decode("ascii", "replace"), nul


def class3_name_binding(source_name_index: int,
                        name_entries: Optional[Sequence[Dict[str, Any]]]
                        ) -> Dict[str, Any]:
    """Resolve one source Name ordinal to the host ordinal the row will carry.

    Only a complete raw Name-block match reuses an existing host ordinal; every
    other nonzero source ordinal uses the prepared appended ordinal from
    ``materialize_cmbs_names`` and therefore depends on the names archive.  The
    zero sentinel stays zero.
    """
    result: Dict[str, Any] = {
        "source_name_index": source_name_index,
        "source_text": None,
        "host_name_index": None,
        "route": None,
        "requires_name_resource_extension": False,
        "existing_host_name_index": None,
        "prepared_host_index": None,
    }
    if name_entries is None:
        result["route"] = "name_namespace_unavailable"
        return result
    if not 0 <= source_name_index < len(name_entries):
        result["route"] = "name_index_outside_namespace"
        return result
    entry = name_entries[source_name_index]
    existing = entry.get("existing_host_name_index")
    prepared = entry.get("prepared_host_index")
    result.update({
        "source_text": entry.get("source_text"),
        "existing_host_name_index": existing,
        "prepared_host_index": prepared,
        "source_status": entry.get("status"),
    })
    if source_name_index == 0:
        result.update({"host_name_index": 0, "route": "zero_sentinel"})
    elif isinstance(existing, int) and not isinstance(existing, bool):
        result.update({"host_name_index": int(existing),
                       "route": "existing_host_name_index"})
    elif isinstance(prepared, int) and not isinstance(prepared, bool):
        result.update({
            "host_name_index": int(prepared),
            "route": "prepared_host_name_index",
            "requires_name_resource_extension": prepared != 0,
        })
    else:
        result["route"] = "name_namespace_entry_has_no_host_index"
    return result


def class3_assign_private_identities(
        identities: Sequence[Tuple[str, int]],
        native_stream_keys: Sequence[int]
        ) -> List[Dict[str, Any]]:
    """Deterministic (source_title, source_profile) -> (union row, stream key).

    Rows are appended after the 11 native host rows in identity-sorted order.
    Stream keys start above every native key and above 0x4000 so a private key
    cannot collide with a native key; the scan compares signed 16-bit values, so
    the allocation is bounded.  Both the offline producer and the runtime module
    apply this same order, so a document's preview and the installed union agree
    when the same profiles are registered.
    """
    used = {int(key) for key in native_stream_keys}
    if any(key < 0 or key > CLASS3_PRIVATE_STREAM_KEY_LIMIT for key in used):
        raise ValueError("native stream key outside the signed 16-bit domain")
    key = CLASS3_PRIVATE_STREAM_KEY_START
    assigned: List[Dict[str, Any]] = []
    for ordinal, (title, profile_id) in enumerate(sorted(identities)):
        while key in used:
            key += 1
        if key > CLASS3_PRIVATE_STREAM_KEY_LIMIT:
            raise ValueError("private mortar stream keys are exhausted")
        used.add(key)
        assigned.append({
            "source_title": title,
            "source_profile_id": int(profile_id),
            "union_row": CLASS3_HOST_ROW_COUNT + ordinal,
            "stream_key": key,
        })
        key += 1
    return assigned


def class3_convert_profile(
        source: Any, host: Any, source_profile_id: int,
        ammo_map: Optional[Dict[int, int]],
        name_entries: Optional[Sequence[Dict[str, Any]]],
        prepared_union_row: int,
        prepared_stream_key: int,
        read_ammo_row: Optional[Any] = None,
        read_descriptor_row: Optional[Any] = None,
        ammo_status: Optional[Dict[int, str]] = None,
        private_sound_authority: Optional[Dict[int, Dict[str, Any]]] = None,
        ) -> Dict[str, Any]:
    """Convert one source 0x228 mortar profile into a host 0x150 row.

    The captured consumers read the same field offsets in both titles for the
    first 0x150 bytes; the source's extra 0xD8 tail is not copied.  The tail has
    no host slot at all: the host row is 0x150 and every host consumer is
    bounded by it.  A decoded-instruction scan of both programs for operand
    constants naming either row array finds no in-row displacement past +0x11C
    (41 source field operands + 2 scan-end compares; the host header's 41 field
    operands + 2 scan-end compares; see
    ``aio/.tmp/SupportPrivate112/source_class3_operands.json``); it bounds the
    captured direct constant-offset consumers only and does not enumerate row
    pointers carried across functions, extra immediate displacements or
    negative displacements, so it neither proves nor denies a source tail
    consumer.  The converted row keeps every consumer-visible value, replaces
    the title-local self id, stream key, Name ordinal and Ammo-id list, and
    leaves the source-embedded NUL name at +0x101.  Ammo ids must all be bound
    by the same-run crosswalk; a missing mapping is an explicit failure, never
    a same-number or native substitution.

    ``read_ammo_row(host_ammo_id)``/``read_descriptor_row(index)`` are optional
    readers used to compare the four Ammo-row consumer values the class-3
    ballistic consumer reads.  Without them those bytes stay unverified in this
    document and are named as such.
    """
    result: Dict[str, Any] = {
        "schema": "aio.cmx2.mortar-profile-conversion.v1",
        "source_profile_id": source_profile_id,
        "prepared_union_row": prepared_union_row,
        "prepared_stream_key": prepared_stream_key,
        "ok": False,
        "unresolved_reasons": [],
        "source_row_hex": None,
        "host_row_hex": None,
        "host_row_bytes": CLASS3_HOST_ROW_BYTES,
        "source_stream_key_u32": None,
        "stream_key_fits_signed_16": False,
        "source_name_index_u32": None,
        "name": None,
        "ammo_bindings": [],
        "consumer_fields": None,
        "ammo_consumer_views": [],
        "ammo_view_status": "reader_unavailable",
        "embedded_name_text": None,
        "embedded_name_terminator_offset": None,
    }
    try:
        source_row = _class3_row(source, source_profile_id, True)
    except ValueError as exc:
        result["unresolved_reasons"].append(f"source_profile_unreadable: {exc}")
        return result
    result["source_row_hex"] = source_row.hex()
    if source_profile_id == 0:
        result["unresolved_reasons"].append(
            "source_profile_zero_is_the_empty_row")
        return result
    if source_profile_id >= CLASS3_SOURCE_ROW_COUNT:
        result["unresolved_reasons"].append(
            f"source_profile_id {source_profile_id} outside the proven "
            f"0..{CLASS3_SOURCE_ROW_COUNT - 1} rows")
        return result
    source_stream_key = _u32(source_row, CLASS3_STREAM_KEY_OFFSET)
    result["source_stream_key_u32"] = source_stream_key
    result["stream_key_fits_signed_16"] = 0 <= source_stream_key <= 0x7FFF
    if not result["stream_key_fits_signed_16"]:
        result["unresolved_reasons"].append(
            "source_stream_key_does_not_fit_the_signed_16_bit_scan_value")
    if not 0 <= prepared_union_row < 0x100000000:
        result["unresolved_reasons"].append("prepared_union_row_invalid")
    if not CLASS3_PRIVATE_STREAM_KEY_START <= prepared_stream_key <= CLASS3_PRIVATE_STREAM_KEY_LIMIT:
        result["unresolved_reasons"].append("prepared_stream_key_outside_private_range")
    try:
        source_profile = class3_profile(source, source_profile_id, True, ammo_map)
    except ValueError as exc:
        result["unresolved_reasons"].append(f"source_profile_view_unreadable: {exc}")
        return result
    result["consumer_fields"] = {
        "field_04_u32": source_profile["field_04_u32"],
        "name_index_u32": source_profile["name_index_u32"],
        "type_u32": source_profile["type_u32"],
        "field_10_u32": source_profile["field_10_u32"],
        "field_14_u32": source_profile["field_14_u32"],
        "count_u32": source_profile["count_u32"],
        "list_ids": source_profile["list_ids"],
        "translated_ammo_ids": source_profile["translated_ammo_ids"],
        "list_floats_u32": source_profile["list_floats_u32"],
        "e4_u32": source_profile["e4_u32"],
        "e8_u32": source_profile["e8_u32"],
        "ec_u32": source_profile["ec_u32"],
        "f0_u32": source_profile["f0_u32"],
        "trailing_dc_u32": source_profile["trailing_dc_u32"],
    }
    result["ammo_consumer_views"] = source_profile["ammo_consumer_views"]
    if source_profile["missing_ammo_ids"]:
        result["unresolved_reasons"].append(
            "source_ammo_ids_have_no_same_run_host_mapping: "
            + ",".join(str(value) for value in source_profile["missing_ammo_ids"]))
    # The list must terminate inside the 24 native slots; FUN_005bcf50 reads
    # exactly 24 entries and the source set consumer stops at the zero.
    list_id_count = 0
    terminated = False
    for slot in range(CLASS3_LIST_MAX):
        offset = CLASS3_LIST_OFFSET + slot * CLASS3_LIST_STRIDE
        if _u32(source_row, offset) == 0:
            terminated = True
            break
        list_id_count += 1
    if not terminated:
        result["unresolved_reasons"].append(
            "source_ammo_list_has_no_zero_terminator_inside_24_slots")
    name_text, terminator = class3_embedded_name(source_row)
    result["embedded_name_text"] = name_text
    result["embedded_name_terminator_offset"] = terminator
    if terminator is None:
        result["unresolved_reasons"].append(
            "source_embedded_name_is_not_nul_terminated_inside_the_host_row")
    name = class3_name_binding(
        _u32(source_row, CLASS3_NAME_INDEX_OFFSET), name_entries)
    result["name"] = name
    result["source_name_index_u32"] = name["source_name_index"]
    if name["host_name_index"] is None:
        result["unresolved_reasons"].append(
            f"source_name_index_unresolved: {name['route']}")
    if result["unresolved_reasons"]:
        return result

    host_row = bytearray(source_row[:CLASS3_HOST_ROW_BYTES])
    struct.pack_into("<I", host_row, CLASS3_SELF_ID_OFFSET, prepared_union_row)
    struct.pack_into("<I", host_row, CLASS3_STREAM_KEY_OFFSET, prepared_stream_key)
    struct.pack_into("<I", host_row, CLASS3_NAME_INDEX_OFFSET,
                     int(name["host_name_index"]))
    bindings: List[Dict[str, Any]] = []
    for slot in range(CLASS3_LIST_MAX):
        offset = CLASS3_LIST_OFFSET + slot * CLASS3_LIST_STRIDE
        source_ammo_id = _u32(source_row, offset)
        if source_ammo_id == 0:
            break
        host_ammo_id = int(ammo_map[source_ammo_id])
        crosswalk_status = (ammo_status or {}).get(source_ammo_id, "same_run_approved")
        native_host_row = crosswalk_status == "NATIVE_ROW_REUSED"
        if native_host_row and not (0 < host_ammo_id < CLASS3_HOST_AMMO_ROWS):
            result["unresolved_reasons"].append(
                f"native_ammo_reuse_outside_host_rows: source Ammo {source_ammo_id} is "
                f"marked NATIVE_ROW_REUSED at host id {host_ammo_id}, outside the "
                f"native Ammo rows 1..{CLASS3_HOST_AMMO_ROWS - 1}")
            continue
        struct.pack_into("<I", host_row, offset, host_ammo_id)
        bindings.append({
            "slot": slot,
            "offset": offset,
            "source_ammo_id": source_ammo_id,
            "host_ammo_id": host_ammo_id,
            "crosswalk_status": crosswalk_status,
            "host_row_domain": "native" if native_host_row else "private",
        })
    result["ammo_bindings"] = bindings
    # +0xE8 is a title-local sound-definition id, the same domain the class-5
    # pool row's +0x28 carries.  A private row installed at runtime is read by
    # the host getter/player (FUN_005BDAF0 -> Packet_Sound -> 0x6CA840), so the
    # source id must be translated; copying it would play another definition.
    source_sound_id = source_profile["e8_u32"]
    translated_sound_id = 0
    if source_sound_id:
        if private_sound_authority is not None:
            # A run that ships private sound definitions binds this field to its
            # own definition id.  The source id is never installed and a
            # same-named host row is never substituted: an unlisted or
            # mismatched id is an explicit failure of this profile.
            entry = private_sound_authority.get(source_sound_id)
            reasons = private_sound_identity_reasons(
                source, source_sound_id, entry)
            if reasons:
                result["unresolved_reasons"].extend(
                    "private_sound_definition_identity_invalid: " + reason
                    for reason in reasons)
                result["host_row_hex"] = bytes(host_row).hex()
                result["ok"] = False
                return result
            translated_sound_id = int(entry["private_definition_id"])
            struct.pack_into("<I", host_row, 0xE8, translated_sound_id)
            result["sound_binding"] = {
                "offset": 0xE8,
                "binding_domain": "private",
                "source_sound_id": source_sound_id,
                "host_sound_id": translated_sound_id,
                "sound_name": entry.get("definition_name"),
                "host_sound_name": entry.get("private_definition_name"),
                "private_definition_id": translated_sound_id,
                "private_definition_name": entry.get("private_definition_name"),
                "identity": ("the same-run private sound export assigns this "
                             "source definition id its private id; the row "
                             "carries that id, never the source index and never "
                             "a same-name host definition"),
            }
        else:
            identity = class5_sound_identity(source, host, source_sound_id)
            if not identity.get("host_sound_id"):
                result["unresolved_reasons"].append(
                    "source_sound_definition_id_has_no_host_identity: "
                    + "; ".join(identity.get("unresolved_reasons") or []))
                result["host_row_hex"] = bytes(host_row).hex()
                result["ok"] = False
                return result
            translated_sound_id = int(identity["host_sound_id"])
            struct.pack_into("<I", host_row, 0xE8, translated_sound_id)
            result["sound_binding"] = {
                "offset": 0xE8,
                "binding_domain": "native",
                "source_sound_id": source_sound_id,
                "host_sound_id": translated_sound_id,
                "sound_name": identity.get("sound_name"),
                "host_sound_name": identity.get("host_sound_name"),
                "identity": ("resolved by definition name (and by consumer fields "
                             "+0x3C..+0x4F when a name repeats), never by number"),
            }
    # Consumer-field re-check against the bytes being handed to the runtime.
    for field, offset in (("type_u32", CLASS3_TYPE_OFFSET),
                          ("count_u32", CLASS3_COUNT_OFFSET),
                          ("e4_u32", CLASS3_E4_OFFSET),
                          ("ec_u32", CLASS3_EC_OFFSET),
                          ("f0_u32", 0xF0),
                          ("trailing_dc_u32", CLASS3_TRAILING_OFFSET),
                          ("field_10_u32", 0x10),
                          ("field_14_u32", 0x14)):
        if _u32(host_row, offset) != source_profile[field]:
            result["unresolved_reasons"].append(
                f"converted_row_{field}_differs_from_source_consumer_value")
    if _u32(host_row, 0xE8) != translated_sound_id:
        result["unresolved_reasons"].append(
            "converted_row_e8_u32_differs_from_the_translated_sound_definition")
    for slot in range(len(source_profile["list_floats_u32"])):
        offset = CLASS3_LIST_OFFSET + slot * CLASS3_LIST_STRIDE
        if _f32_bits(host_row, offset + 4) != source_profile["list_floats_u32"][slot]:
            result["unresolved_reasons"].append(
                f"converted_row_list_float_{slot}_differs_from_source")
    # Optional Ammo consumer-domain check.  The source view reads the source
    # Ammo row at the source id; the converted profile reads the host row at the
    # crosswalked id.  The four values are compared through their consumers,
    # not through the title-local row index numbers.
    if read_ammo_row is not None and read_descriptor_row is not None:
        result["ammo_view_status"] = "verified"
        for view in source_profile["ammo_consumer_views"]:
            source_ammo_id = view.get("source_ammo_id")
            if not source_ammo_id:
                continue
            host_ammo_id = view.get("host_ammo_id")
            try:
                host_ammo = read_ammo_row(int(host_ammo_id))
                descriptor_row = read_descriptor_row(int(_u32(host_ammo, 0x14)))
                subtable_value = _u32(descriptor_row, 0)
                second_index = _u32(host_ammo, 0x48)
                second_ammo = read_ammo_row(int(second_index))
                second_plus_2c = _f32_bits(second_ammo, 0x2C)
            except (TypeError, ValueError, IndexError) as exc:
                result["ammo_view_status"] = "reader_failed"
                result["unresolved_reasons"].append(
                    f"ammo_consumer_view_reader_failed_for_source_{source_ammo_id}: {exc}")
                continue
            comparisons = (
                ("subtable_plus_00_u32", view.get("subtable_plus_00_u32"),
                 subtable_value),
                ("ammo_plus_2c_u32", view.get("ammo_plus_2c_u32"),
                 _f32_bits(host_ammo, 0x2C)),
                ("second_ammo_plus_2c_u32", view.get("second_ammo_plus_2c_u32"),
                 second_plus_2c),
                ("ammo_plus_4c_u32", view.get("ammo_plus_4c_u32"),
                 _u32(host_ammo, 0x4C)),
            )
            for field, source_value, host_value in comparisons:
                if source_value != host_value:
                    result["unresolved_reasons"].append(
                        f"ammo_{source_ammo_id}_host_{host_ammo_id}_{field}: "
                        f"source {source_value!r} host {host_value!r}")
    result["host_row_hex"] = bytes(host_row).hex()
    result["ok"] = not result["unresolved_reasons"]
    return result


def _class3_compare(source_profile: Dict[str, Any],
                    host_profile: Dict[str, Any],
                    sound_identity: Optional[Dict[str, Any]] = None
                    ) -> List[Dict[str, Any]]:
    """Every difference the captured class-3 consumers can observe.

    Row id, Name index and the raw ammo ids are title-local and are compared
    through their consumers instead: the translated ammo ids and the ammo row
    views.  ``+0xE8`` is the title-local sound-definition id, so it is compared
    through its resolved host identity (``sound_identity``) and never by number;
    a missing or ambiguous identity is itself a difference.  Every other field
    in the row is compared verbatim.
    """
    differences: List[Dict[str, Any]] = []
    translated_sound_id = None
    if sound_identity is not None:
        translated_sound_id = sound_identity.get("host_sound_id")
    if translated_sound_id != host_profile["e8_u32"]:
        differences.append({
            "field": "e8_u32",
            "source": source_profile["e8_u32"],
            "host": host_profile["e8_u32"],
            "translated_host_sound_id": translated_sound_id,
            "sound_identity_status": (sound_identity or {}).get("status"),
            "sound_identity_reasons":
                (sound_identity or {}).get("unresolved_reasons") or [],
        })
    for field in ("field_04_u32", "type_u32", "field_10_u32", "field_14_u32",
                  "count_u32", "e4_u32", "ec_u32", "f0_u32",
                  "trailing_dc_u32"):
        if source_profile[field] != host_profile[field]:
            differences.append({"field": field, "source": source_profile[field],
                                "host": host_profile[field]})
    if source_profile["translated_ammo_ids"] != host_profile["list_ids"]:
        differences.append({
            "field": "translated_ammo_ids",
            "source": source_profile["translated_ammo_ids"],
            "host": host_profile["list_ids"],
            "source_raw_ids": source_profile["list_ids"],
            "missing_ammo_ids": source_profile["missing_ammo_ids"],
        })
    if source_profile["list_floats_u32"] != host_profile["list_floats_u32"]:
        differences.append({"field": "list_floats_u32",
                            "source": source_profile["list_floats_u32"],
                            "host": host_profile["list_floats_u32"]})
    # The ammo consumer view is indexed by the translated id; compare the
    # values read by FUN_005C4560 / FUN_005BE250 for every translated entry.
    source_views = source_profile["ammo_consumer_views"]
    host_views = host_profile["ammo_consumer_views"]
    for slot in range(min(len(source_views), len(host_views))):
        left = source_views[slot]
        right = host_views[slot]
        for key in ("ammo_plus_14_u32", "subtable_plus_00_u32",
                    "ammo_plus_2c_u32", "ammo_plus_48_u32",
                    "second_ammo_plus_2c_u32", "ammo_plus_4c_u32"):
            if left.get(key) != right.get(key):
                differences.append({
                    "field": f"ammo_consumer_views[{slot}].{key}",
                    "source": left.get(key), "host": right.get(key),
                    "source_ammo_id": left.get("source_ammo_id"),
                    "host_ammo_id": right.get("host_ammo_id"),
                })
    return differences


def resolve_class3(source: Any, host: Any, source_payload: int,
                   candidates: Sequence[Dict[str, Any]],
                   ammo_map: Optional[Dict[int, int]],
                   name_entries: Optional[Sequence[Dict[str, Any]]] = None,
                   prepared_union_row: Optional[int] = None,
                   prepared_stream_key: Optional[int] = None,
                   read_ammo_row: Optional[Any] = None,
                   read_descriptor_row: Optional[Any] = None) -> Dict[str, Any]:
    """Resolve a class-3 payload against host descriptor rows.

    The profile's ammo ids are translated through the same-run ammo crosswalk
    before comparison.  When an id has no approved host mapping, the profile
    cannot be equivalent: the host consumer would look up a different ammo row.
    When every consumer value is representable but no static host row carries
    the translated private Ammo ids, the result names the private profile route
    (``private_row_required``) and carries the prepared 0x150-byte host row.
    """
    result: Dict[str, Any] = {
        "schema": SCHEMA,
        "class": 3,
        "route": "class3_mortar_profile_consumer_domain",
        "source_payload": source_payload,
        "consumer_sites": CLASS3_CONSUMER_SITES,
        "native_reuse_ok": False,
        "host_descriptor_id": None,
        "host_payload": None,
        "source_profile": None,
        "candidate_comparisons": [],
        "private_row_required": False,
        "private_profile": None,
        "unresolved_reason": None,
        "sound_identity": None,
    }
    try:
        source_profile = class3_profile(source, source_payload, True, ammo_map)
    except ValueError as exc:
        result["unresolved_reason"] = f"source_profile_unreadable: {exc}"
        return result
    result["source_profile"] = source_profile
    if source_profile["missing_ammo_ids"]:
        result["unresolved_reason"] = (
            "source_profile_ammo_ids_have_no_approved_host_mapping: "
            + ",".join(str(value) for value in source_profile["missing_ammo_ids"]))
        return result
    matched: List[Dict[str, Any]] = []
    sound_identity = None
    if source_profile["e8_u32"]:
        sound_identity = class5_sound_identity(source, host, source_profile["e8_u32"])
    result["sound_identity"] = sound_identity
    for candidate in candidates:
        payload = candidate.get("payload")
        descriptor_id = candidate.get("descriptor_id")
        comparison: Dict[str, Any] = {
            "host_descriptor_id": descriptor_id,
            "host_payload": payload,
            "payload_equal_outside_low16": bool(candidate.get("payload_equal")),
        }
        try:
            host_profile = class3_profile(host, int(payload), False, None)
        except (TypeError, ValueError) as exc:
            comparison["error"] = str(exc)
            result["candidate_comparisons"].append(comparison)
            continue
        comparison["host_profile"] = host_profile
        comparison["differences"] = _class3_compare(
            source_profile, host_profile, sound_identity)
        comparison["matches"] = (not comparison["differences"]
                                 and bool(candidate.get("payload_equal")))
        result["candidate_comparisons"].append(comparison)
        if comparison["matches"]:
            matched.append(comparison)
    if len(matched) == 1:
        chosen = matched[0]
        result.update({
            "native_reuse_ok": True,
            "host_descriptor_id": chosen["host_descriptor_id"],
            "host_payload": chosen["host_payload"],
            "host_profile": chosen["host_profile"],
        })
        return result
    if len(matched) > 1:
        result["unresolved_reason"] = (
            "multiple_host_profiles_match_every_consumer_value: "
            + ",".join(str(row["host_payload"]) for row in matched))
        return result
    if (name_entries is not None
            and prepared_union_row is not None
            and prepared_stream_key is not None):
        conversion = class3_convert_profile(
            source, host, source_payload, ammo_map, name_entries,
            prepared_union_row, prepared_stream_key,
            read_ammo_row=read_ammo_row,
            read_descriptor_row=read_descriptor_row)
        result["private_profile"] = conversion
        if conversion.get("ok"):
            result["private_row_required"] = True
            result["unresolved_reason"] = (
                "no static host profile can carry the same-run private Ammo "
                "ids; the prepared private profile preserves every captured "
                "consumer value and binds the Ammo list through the crosswalk")
        else:
            result["unresolved_reason"] = (
                "private_profile_conversion_incomplete: "
                + "; ".join(conversion.get("unresolved_reasons") or []))
        return result
    result["unresolved_reason"] = (
        "no_host_profile_matches_every_consumer_value; the profile's ammo-id "
        "list is resolved through this run's ammo crosswalk and the host static "
        "profiles carry native ammo ids, so the station's ammo set/ballistics "
        "cannot be preserved by any host native descriptor")
    return result
