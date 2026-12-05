#!/usr/bin/env python3
"""Lossless CMx2 v0x9B scenario TOENode, deployment, reinforcements, and meta1 codec.

Verified against the CMSF2 v2.13 target build (FUN_00727a60 / FUN_00728160 /
FUN_00728a30 / FUN_00579640 / FUN_005796f0 / FUN_00592a50 / FUN_006381e0 /
FUN_006db940) and the shipped CMBS build (FUN_00730ac0 / FUN_007313a0 /
FUN_005987f0 / FUN_0063f410); no CMBS release label is asserted.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence

from . import cmsf2_v9b

_MOD_TAG_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def normalize_mod_tag(tag: str) -> str:
    """Normalize and validate a CMSF2 scenario Mod Tag against FUN_006909b0 token chars."""
    cleaned = tag.strip()
    if not cleaned or not _MOD_TAG_RE.match(cleaned):
        raise ValueError(
            f"Invalid Mod Tag {tag!r}; expected non-empty [A-Za-z0-9_-]+ token"
        )
    return cleaned.lower()


class _BitReader:
    __slots__ = ("_data", "_bit_pos", "_total_bits")

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._bit_pos = 0
        self._total_bits = len(data) * 8

    def read(self, width: int) -> int:
        if width < 0 or self._bit_pos + width > self._total_bits:
            raise cmsf2_v9b.Cmsf2FormatError("bitfield read past buffer end")
        val = 0
        for _ in range(width):
            byte_val = self._data[self._bit_pos >> 3]
            bit = (byte_val >> (7 - (self._bit_pos & 7))) & 1
            val = (val << 1) | bit
            self._bit_pos += 1
        return val


class _BitWriter:
    __slots__ = ("_bytes", "_cur", "_bits_in_cur")

    def __init__(self) -> None:
        self._bytes = bytearray()
        self._cur = 0
        self._bits_in_cur = 0

    def write(self, value: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bit = (value >> shift) & 1
            self._cur = (self._cur << 1) | bit
            self._bits_in_cur += 1
            if self._bits_in_cur == 8:
                self._bytes.append(self._cur)
                self._cur = 0
                self._bits_in_cur = 0

    def finish(self) -> bytes:
        if self._bits_in_cur > 0:
            self._bytes.append(self._cur << (8 - self._bits_in_cur))
            self._cur = 0
            self._bits_in_cur = 0
        return bytes(self._bytes)


def _req(data: bytes, cur: int, n: int, label: str) -> bytes:
    if cur + n > len(data):
        raise cmsf2_v9b.Cmsf2FormatError(
            f"truncated {label} at offset 0x{cur:X} (need {n} B, have {len(data) - cur} B)"
        )
    return data[cur:cur + n]


def _read_u16_str(data: bytes, cur: int, label: str) -> tuple[bytes, int]:
    slen = struct.unpack_from("<H", _req(data, cur, 2, f"{label} len"), 0)[0]
    cur += 2
    raw_str = _req(data, cur, slen, f"{label} body")
    return raw_str, cur + slen


def _write_u16_str(out: bytearray, s: bytes) -> None:
    out.extend(struct.pack("<H", len(s)))
    out.extend(s)


@dataclass
class DeploymentRecord:
    """FUN_00579640 / FUN_005796f0 17-byte unit deployment & transport link record."""
    deploy_mode: int
    flag1: int
    flag2: int
    pad4: int
    d1: int
    d2: int
    d3: int
    d4: int

    @classmethod
    def parse(cls, data: bytes, cur: int) -> tuple["DeploymentRecord", int]:
        chunk = _req(data, cur, 17, "DeploymentRecord")
        br = _BitReader(chunk[:1])
        deploy_mode = br.read(2)
        flag1 = br.read(1)
        flag2 = br.read(1)
        pad4 = br.read(4)
        d1, d2, d3, d4 = struct.unpack_from("<IIII", chunk, 1)
        return cls(deploy_mode, flag1, flag2, pad4, d1, d2, d3, d4), cur + 17

    def to_bytes(self) -> bytes:
        bw = _BitWriter()
        bw.write(self.deploy_mode, 2)
        bw.write(self.flag1, 1)
        bw.write(self.flag2, 1)
        bw.write(self.pad4, 4)
        return bw.finish() + struct.pack("<IIII", self.d1, self.d2, self.d3, self.d4)


@dataclass
class SubDeploymentRecord:
    """Split-team / sub-element deployment record (1B split_kind + 17B DeploymentRecord)."""
    split_kind: int
    deploy: DeploymentRecord

    @classmethod
    def parse(cls, data: bytes, cur: int) -> tuple["SubDeploymentRecord", int]:
        split_kind = struct.unpack_from("<b", _req(data, cur, 1, "SubDeploymentRecord split_kind"), 0)[0]
        deploy, cur = DeploymentRecord.parse(data, cur + 1)
        return cls(split_kind, deploy), cur

    def to_bytes(self) -> bytes:
        return struct.pack("<b", self.split_kind) + self.deploy.to_bytes()


@dataclass
class CampaignCoreLink:
    """Optional campaign core-unit link block on TOENode (+0x40..+0x68)."""
    link_id: int
    b1: int = 0
    b2: int = 0
    b3: int = 0
    name: bytes = b""

    @classmethod
    def parse(cls, data: bytes, cur: int) -> tuple["CampaignCoreLink", int]:
        link_id = struct.unpack_from("<I", _req(data, cur, 4, "CampaignCoreLink id"), 0)[0]
        cur += 4
        if link_id == 0:
            return cls(link_id=0), cur
        b1, b2, b3 = _req(data, cur, 3, "CampaignCoreLink flags")
        cur += 3
        name, cur = _read_u16_str(data, cur, "CampaignCoreLink name")
        return cls(link_id, b1, b2, b3, name), cur

    def to_bytes(self) -> bytes:
        out = bytearray(struct.pack("<I", self.link_id))
        if self.link_id != 0:
            out.extend((self.b1 & 0xFF, self.b2 & 0xFF, self.b3 & 0xFF))
            _write_u16_str(out, self.name)
        return bytes(out)


@dataclass
class ToeNode:
    """Complete CMx2 v0x9B TOENode tree node (FUN_00727a60 / FUN_00728160)."""
    inst_id: int
    flag_3c: int
    flag_3d: int
    flag_3e: int
    has_custom_name: int
    has_crew_template: int
    type_tag: int
    slot_28: int
    sub_deploy_count: int
    soft_exp: int
    soft_mot: int
    soft_eq: int
    soft_fit: int
    soft_lead_plus2: int
    soft_headcount: int
    soft_supply: int
    reserved_2b: int
    flag_118: int
    flag_b0: int
    branch_key: int
    tag_f0: int
    tag_f1: int
    ai_group_minus2: int
    nation_key: int
    field_114: int
    soft_veh_status: int
    tail_pad_5bits: int
    byte_f2: int
    primary_token: int
    service_camo_key: int
    crew_template_token: Optional[int]
    custom_name: Optional[bytes]
    pool_extra: Optional[bytes]
    rng_seed_a8: int
    deploy_seed_ac: Optional[int]
    main_deploy: Optional[DeploymentRecord]
    sub_deploys: list[SubDeploymentRecord]
    pool_history: list[int]
    campaign_link: CampaignCoreLink
    children: list["ToeNode"] = field(default_factory=list)

    @classmethod
    def parse(cls, data: bytes, cur: int) -> tuple["ToeNode", int]:
        inst_id = struct.unpack_from("<I", _req(data, cur, 4, "TOENode inst_id"), 0)[0]
        cur += 4
        bf = _req(data, cur, 9, "TOENode bitfield")
        cur += 9
        br = _BitReader(bf)
        flag_3c = br.read(1)
        flag_3d = br.read(1)
        flag_3e = br.read(1)
        has_custom_name = br.read(1)
        has_crew_template = br.read(1)
        type_tag = br.read(4)
        slot_28 = br.read(5)
        sub_deploy_count = br.read(2)
        soft_exp = br.read(3)
        soft_mot = br.read(3)
        soft_eq = br.read(3)
        soft_fit = br.read(2)
        soft_lead_plus2 = br.read(3)
        soft_headcount = br.read(3)
        soft_supply = br.read(3)
        reserved_2b = br.read(2)
        flag_118 = br.read(1)
        flag_b0 = br.read(1)
        branch_key = br.read(5)
        tag_f0 = br.read(3)
        tag_f1 = br.read(3)
        ai_group_minus2 = br.read(4)
        nation_key = br.read(5)
        field_114 = br.read(4)
        soft_veh_status = br.read(3)
        tail_pad_5bits = br.read(5)

        byte_f2 = _req(data, cur, 1, "TOENode byte_f2")[0]
        cur += 1
        primary_token = struct.unpack_from("<H", _req(data, cur, 2, "TOENode primary_token"), 0)[0]
        cur += 2
        service_camo_key = struct.unpack_from("<b", _req(data, cur, 1, "TOENode service_camo_key"), 0)[0]
        cur += 1

        crew_template_token: Optional[int] = None
        if has_crew_template:
            crew_template_token = struct.unpack_from("<H", _req(data, cur, 2, "TOENode crew_template_token"), 0)[0]
            cur += 2

        custom_name: Optional[bytes] = None
        if has_custom_name:
            custom_name, cur = _read_u16_str(data, cur, "TOENode custom_name")

        pool_extra: Optional[bytes] = None
        if type_tag == 3:
            pool_extra = _req(data, cur, 4, "TOENode pool_extra")
            cur += 4

        rng_seed_a8 = struct.unpack_from("<I", _req(data, cur, 4, "TOENode rng_seed_a8"), 0)[0]
        cur += 4

        deploy_seed_ac: Optional[int] = None
        main_deploy: Optional[DeploymentRecord] = None
        if type_tag not in (2, 9, 10):
            deploy_seed_ac = struct.unpack_from("<I", _req(data, cur, 4, "TOENode deploy_seed_ac"), 0)[0]
            cur += 4
            main_deploy, cur = DeploymentRecord.parse(data, cur)

        sub_deploys: list[SubDeploymentRecord] = []
        for _ in range(sub_deploy_count):
            sd, cur = SubDeploymentRecord.parse(data, cur)
            sub_deploys.append(sd)

        ph_cnt = _req(data, cur, 1, "TOENode pool_history count")[0]
        cur += 1
        ph_raw = _req(data, cur, ph_cnt * 2, "TOENode pool_history")
        cur += ph_cnt * 2
        pool_history = list(struct.unpack_from(f"<{ph_cnt}H", ph_raw, 0)) if ph_cnt else []

        campaign_link, cur = CampaignCoreLink.parse(data, cur)

        child_count = struct.unpack_from("<I", _req(data, cur, 4, "TOENode child_count"), 0)[0]
        cur += 4
        children: list[ToeNode] = []
        for _ in range(child_count):
            child, cur = cls.parse(data, cur)
            children.append(child)

        return (
            cls(
                inst_id=inst_id,
                flag_3c=flag_3c,
                flag_3d=flag_3d,
                flag_3e=flag_3e,
                has_custom_name=has_custom_name,
                has_crew_template=has_crew_template,
                type_tag=type_tag,
                slot_28=slot_28,
                sub_deploy_count=sub_deploy_count,
                soft_exp=soft_exp,
                soft_mot=soft_mot,
                soft_eq=soft_eq,
                soft_fit=soft_fit,
                soft_lead_plus2=soft_lead_plus2,
                soft_headcount=soft_headcount,
                soft_supply=soft_supply,
                reserved_2b=reserved_2b,
                flag_118=flag_118,
                flag_b0=flag_b0,
                branch_key=branch_key,
                tag_f0=tag_f0,
                tag_f1=tag_f1,
                ai_group_minus2=ai_group_minus2,
                nation_key=nation_key,
                field_114=field_114,
                soft_veh_status=soft_veh_status,
                tail_pad_5bits=tail_pad_5bits,
                byte_f2=byte_f2,
                primary_token=primary_token,
                service_camo_key=service_camo_key,
                crew_template_token=crew_template_token,
                custom_name=custom_name,
                pool_extra=pool_extra,
                rng_seed_a8=rng_seed_a8,
                deploy_seed_ac=deploy_seed_ac,
                main_deploy=main_deploy,
                sub_deploys=sub_deploys,
                pool_history=pool_history,
                campaign_link=campaign_link,
                children=children,
            ),
            cur,
        )

    def to_bytes(self) -> bytes:
        out = bytearray(struct.pack("<I", self.inst_id))
        bw = _BitWriter()
        bw.write(self.flag_3c, 1)
        bw.write(self.flag_3d, 1)
        bw.write(self.flag_3e, 1)
        bw.write(1 if self.custom_name is not None else 0, 1)
        bw.write(1 if self.crew_template_token is not None else 0, 1)
        bw.write(self.type_tag, 4)
        bw.write(self.slot_28, 5)
        bw.write(len(self.sub_deploys), 2)
        bw.write(self.soft_exp, 3)
        bw.write(self.soft_mot, 3)
        bw.write(self.soft_eq, 3)
        bw.write(self.soft_fit, 2)
        bw.write(self.soft_lead_plus2, 3)
        bw.write(self.soft_headcount, 3)
        bw.write(self.soft_supply, 3)
        bw.write(self.reserved_2b, 2)
        bw.write(self.flag_118, 1)
        bw.write(self.flag_b0, 1)
        bw.write(self.branch_key, 5)
        bw.write(self.tag_f0, 3)
        bw.write(self.tag_f1, 3)
        bw.write(self.ai_group_minus2, 4)
        bw.write(self.nation_key, 5)
        bw.write(self.field_114, 4)
        bw.write(self.soft_veh_status, 3)
        bw.write(self.tail_pad_5bits, 5)
        out.extend(bw.finish())

        out.append(self.byte_f2 & 0xFF)
        out.extend(struct.pack("<Hb", self.primary_token, self.service_camo_key))
        if self.crew_template_token is not None:
            out.extend(struct.pack("<H", self.crew_template_token))
        if self.custom_name is not None:
            _write_u16_str(out, self.custom_name)
        if self.type_tag == 3:
            if self.pool_extra is None or len(self.pool_extra) != 4:
                raise cmsf2_v9b.Cmsf2FormatError("TOENode type_tag=3 requires 4B pool_extra")
            out.extend(self.pool_extra)
        out.extend(struct.pack("<I", self.rng_seed_a8))
        if self.type_tag not in (2, 9, 10):
            if self.deploy_seed_ac is None or self.main_deploy is None:
                raise cmsf2_v9b.Cmsf2FormatError("TOENode non-2/9/10 requires deploy_seed_ac and main_deploy")
            out.extend(struct.pack("<I", self.deploy_seed_ac))
            out.extend(self.main_deploy.to_bytes())
        for sd in self.sub_deploys:
            out.extend(sd.to_bytes())
        out.append(len(self.pool_history) & 0xFF)
        if self.pool_history:
            out.extend(struct.pack(f"<{len(self.pool_history)}H", *self.pool_history))
        out.extend(self.campaign_link.to_bytes())
        out.extend(struct.pack("<I", len(self.children)))
        for child in self.children:
            out.extend(child.to_bytes())
        return bytes(out)


@dataclass
class ReinforcementEntry:
    """FUN_00592a50 / FUN_005987f0 reinforcement schedule slot."""
    b1: int
    b2: int
    b3: int
    b4: int
    delay_or_flags: int
    name: bytes

    @classmethod
    def parse(cls, data: bytes, cur: int) -> tuple["ReinforcementEntry", int]:
        b1, b2, b3, b4 = _req(data, cur, 4, "ReinforcementEntry flags")
        delay_or_flags = struct.unpack_from("<I", _req(data, cur + 4, 4, "ReinforcementEntry delay"), 0)[0]
        name, cur = _read_u16_str(data, cur + 8, "ReinforcementEntry name")
        return cls(b1, b2, b3, b4, delay_or_flags, name), cur

    def to_bytes(self) -> bytes:
        out = bytearray((self.b1 & 0xFF, self.b2 & 0xFF, self.b3 & 0xFF, self.b4 & 0xFF))
        out.extend(struct.pack("<I", self.delay_or_flags))
        _write_u16_str(out, self.name)
        return bytes(out)


@dataclass
class ScenarioForceTail:
    """Complete post-FUN_00636FF0 scenario force/reinforcements/tail-padding segment."""
    post_state_dwords: tuple[int, int]
    side_trees: tuple[list[ToeNode], list[ToeNode]]
    reinforcements: list[ReinforcementEntry]
    v9a_byte: int
    campaign_flag: int
    tail_padding: bytes


def parse_scenario_force_tail(data: bytes) -> ScenarioForceTail:
    """Parse post-FUN_00636FF0 force trees, reinforcements, and tail padding to EOF."""
    d0, d1 = struct.unpack_from("<II", _req(data, 0, 8, "post_state_dwords"), 0)
    cur = 8
    sides: list[list[ToeNode]] = []
    for side_idx in range(2):
        rcnt = struct.unpack_from("<I", _req(data, cur, 4, f"side {side_idx} root count"), 0)[0]
        cur += 4
        roots: list[ToeNode] = []
        for _ in range(rcnt):
            node, cur = ToeNode.parse(data, cur)
            roots.append(node)
        sides.append(roots)

    reinf_cnt = struct.unpack_from("<I", _req(data, cur, 4, "reinforcements count"), 0)[0]
    cur += 4
    reinforcements: list[ReinforcementEntry] = []
    for _ in range(reinf_cnt):
        entry, cur = ReinforcementEntry.parse(data, cur)
        reinforcements.append(entry)

    v9a_byte, campaign_flag = _req(data, cur, 2, "v9a_byte + campaign_flag")
    cur += 2
    return ScenarioForceTail(
        post_state_dwords=(d0, d1),
        side_trees=(sides[0], sides[1]),
        reinforcements=reinforcements,
        v9a_byte=v9a_byte,
        campaign_flag=campaign_flag,
        tail_padding=data[cur:],
    )


def serialize_scenario_force_tail(tail: ScenarioForceTail) -> bytes:
    """Serialize a ScenarioForceTail back to exact v0x9B wire bytes."""
    out = bytearray(struct.pack("<II", tail.post_state_dwords[0], tail.post_state_dwords[1]))
    for roots in tail.side_trees:
        out.extend(struct.pack("<I", len(roots)))
        for root in roots:
            out.extend(root.to_bytes())
    out.extend(struct.pack("<I", len(tail.reinforcements)))
    for entry in tail.reinforcements:
        out.extend(entry.to_bytes())
    out.append(tail.v9a_byte & 0xFF)
    out.append(tail.campaign_flag & 0xFF)
    out.extend(tail.tail_padding)
    return bytes(out)


def _parse_meta1_layout(meta1_bytes: bytes) -> tuple[int, int, int, list[str]]:
    """Parse the meta1 body up to the trailing 19-byte block.

    The same layout is read by the CMSF2 host (FUN_006381e0) and the CMBS build
    (FUN_0063f410); the two addresses name different binaries, not two layouts.
    """
    cur = 4  # 4 leading bytes
    _req(meta1_bytes, 0, 4, "meta1 leading bytes")
    _, cur = _read_u16_str(meta1_bytes, cur, "meta1 str1")
    _, cur = _read_u16_str(meta1_bytes, cur, "meta1 str2")
    img_len = struct.unpack_from("<I", _req(meta1_bytes, cur, 4, "meta1 img len"), 0)[0]
    cur += 4
    _req(meta1_bytes, cur, img_len, "meta1 img body")
    cur += img_len
    _, cur = _read_u16_str(meta1_bytes, cur, "meta1 str3")

    mod_tags_off = cur
    mod_tags_present = _req(meta1_bytes, cur, 1, "meta1 mod_tags_present")[0]
    cur += 1
    existing_tags: list[str] = []
    if mod_tags_present != 0:
        tag_count = struct.unpack_from("<I", _req(meta1_bytes, cur, 4, "meta1 mod_tags count"), 0)[0]
        cur += 4
        for idx in range(tag_count):
            raw_tag, cur = _read_u16_str(meta1_bytes, cur, f"meta1 mod_tag[{idx}]")
            existing_tags.append(raw_tag.decode("latin-1"))

    trailing_off = cur
    _req(meta1_bytes, trailing_off, 19, "meta1 trailing block")
    if trailing_off + 19 != len(meta1_bytes):
        raise cmsf2_v9b.Cmsf2FormatError(
            f"meta1 length mismatch: parsed end=0x{trailing_off + 19:X} != len=0x{len(meta1_bytes):X}"
        )
    return mod_tags_off, mod_tags_present, trailing_off, existing_tags


def parse_meta1_mod_tags(meta1_bytes: bytes) -> list[str]:
    """Return existing Mod Tags from CMSF2 host (FUN_006381e0) meta1 bytes."""
    _, _, _, existing_tags = _parse_meta1_layout(meta1_bytes)
    return existing_tags


def rewrite_meta1(
    meta1_bytes: bytes,
    *,
    nation_key_map: Mapping[int, int] | None = None,
    add_mod_tags: Sequence[str] = (),
) -> tuple[bytes, dict[str, Any]]:
    """Rewrite meta1 Mod Tags (FUN_00637e90/FUN_006db330) and/or trailing side nation keys.

    When add_mod_tags is empty, preserves the original Mod Tags byte slice verbatim.
    """
    mod_tags_off, mod_tags_present, trailing_off, existing_tags = _parse_meta1_layout(meta1_bytes)
    trailing_19 = bytearray(meta1_bytes[trailing_off:])

    remaps: list[dict[str, int]] = []
    if nation_key_map is not None:
        for side_idx in range(2):
            src_key = trailing_19[17 + side_idx]
            if src_key not in nation_key_map:
                raise ValueError(f"unmapped meta1 side {side_idx} nation key {src_key}")
            dst_key = int(nation_key_map[src_key])
            trailing_19[17 + side_idx] = dst_key & 0xFF
            remaps.append({"side": side_idx, "source_key": src_key, "host_key": dst_key})

    merged_tags = list(existing_tags)
    seen_lower = {t.lower() for t in merged_tags}
    added_tags: list[str] = []
    for raw_tag in add_mod_tags:
        norm = normalize_mod_tag(raw_tag)
        if norm not in seen_lower:
            seen_lower.add(norm)
            merged_tags.append(norm)
            added_tags.append(norm)

    out = bytearray(meta1_bytes[:mod_tags_off])
    if add_mod_tags:
        out.append(1)
        out.extend(struct.pack("<I", len(merged_tags)))
        for tag in merged_tags:
            _write_u16_str(out, tag.encode("ascii"))
    else:
        out.extend(meta1_bytes[mod_tags_off:trailing_off])
    out.extend(trailing_19)

    return bytes(out), {
        "side_nation_remaps": remaps,
        "mod_tags_present": bool(mod_tags_present or add_mod_tags),
        "existing_mod_tags": existing_tags,
        "added_mod_tags": added_tags,
        "final_mod_tags": merged_tags,
    }


def rewrite_meta1_nation_keys(
    meta1_bytes: bytes,
    nation_key_map: Mapping[int, int],
) -> tuple[bytes, dict[str, Any]]:
    """Parse meta1 to EOF and remap trailing side nation keys.

    Layout is shared by the CMSF2 host (FUN_006381e0) and the CMBS build
    (FUN_0063f410); only this option rewrites values, raw preservation does not.
    """
    return rewrite_meta1(meta1_bytes, nation_key_map=nation_key_map)
