#!/usr/bin/env python3
"""Target publish and derived-cache context contracts for AIO pack builds."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = Path(__file__).resolve().parent
DEFAULT_HOST_EXE = REPO_ROOT / "CM Shock Force 2.exe"

TARGET_HOST_SPEC: Dict[str, str] = {
    "title": "CMSF2",
    "executable": "CM Shock Force 2.exe",
    "version_exact": "v2.13",
    "image_base": "0x00400000",
}


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA256 for *path*, or all-zeros if absent."""
    if not path.exists():
        return "0" * 64
    hasher = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def implementation_sha256(*names: str) -> str:
    """Digest tool modules whose logic shapes cached converter/resolver output."""
    hasher = hashlib.sha256()
    for name in names:
        path = TOOLS_DIR / name
        hasher.update(name.encode("ascii"))
        hasher.update(b"\x00")
        hasher.update(path.read_bytes() if path.is_file() else b"<missing>")
        hasher.update(b"\x00")
    return hasher.hexdigest()


def compute_runtime_input_fingerprint(
    formations_file: Path,
    fieldmap_file: Path,
    *,
    identity_map_path: Optional[Path] = None,
    token_base: Optional[int] = None,
) -> Dict[str, Any]:
    """Build the unified fingerprint shared by host_converter and pack_builder."""
    resolved_map = Path(identity_map_path) if identity_map_path is not None else None
    return {
        "formations_sha256": sha256_file(Path(formations_file)),
        "fieldmap_sha256": sha256_file(Path(fieldmap_file)),
        "converter_version": "3",
        "host_converter_sha256": implementation_sha256(
            "host_converter.py", "vehicle_model_bindings.py", "pack_runtime_context.py"
        ),
        "identity_map_sha256": (
            sha256_file(resolved_map)
            if resolved_map is not None and resolved_map.is_file()
            else None
        ),
        "token_base": int(token_base) if token_base is not None else None,
    }


@dataclass(frozen=True)
class TargetPublishContext:
    """Bound target mods/Data/registry/host contract shared by plan_pack and publish_pack."""

    mods_dir: Path
    data_dir: Path
    registry_path: Path
    host_exe: Path
    publish_root: Path
    host_title: str = TARGET_HOST_SPEC["title"]
    host_executable: str = TARGET_HOST_SPEC["executable"]
    host_version_exact: str = TARGET_HOST_SPEC["version_exact"]
    host_image_base: str = TARGET_HOST_SPEC["image_base"]
    planned_registry_sha256: Optional[str] = None

    @classmethod
    def from_roots(
        cls,
        publish_root: Optional[Path] = None,
        *,
        mods_dir: Optional[Path] = None,
        data_dir: Optional[Path] = None,
        registry_path: Optional[Path] = None,
        host_exe: Optional[Path] = None,
    ) -> "TargetPublishContext":
        root = Path(publish_root).resolve() if publish_root is not None else REPO_ROOT
        mods = Path(mods_dir).resolve() if mods_dir is not None else (root / "mods")
        data = Path(data_dir).resolve() if data_dir is not None else (root / "Data")
        reg = (
            Path(registry_path).resolve()
            if registry_path is not None
            else (mods / "aio_packs.json")
        )
        hexec = Path(host_exe).resolve() if host_exe is not None else DEFAULT_HOST_EXE
        base_root = Path(publish_root).resolve() if publish_root is not None else mods.parent
        return cls(
            mods_dir=mods,
            data_dir=data,
            registry_path=reg,
            host_exe=hexec,
            publish_root=base_root,
        )

    def target_host_dict(self) -> Dict[str, str]:
        return {
            "title": self.host_title,
            "executable": self.host_executable,
            "version_exact": self.host_version_exact,
            "image_base": self.host_image_base,
        }

    def read_registry_sha256(self) -> Optional[str]:
        if not self.registry_path.is_file():
            return None
        return sha256_file(self.registry_path)

    def with_planned_registry_digest(self) -> "TargetPublishContext":
        return replace(self, planned_registry_sha256=self.read_registry_sha256())

    def install_path_for(self, destination: Path) -> str:
        resolved = Path(destination).resolve()
        return resolved.relative_to(self.publish_root.resolve()).as_posix()

    def to_json_dict(self) -> Dict[str, Any]:
        return {
            "mods_dir": str(self.mods_dir),
            "data_dir": str(self.data_dir),
            "registry_path": str(self.registry_path),
            "host_exe": str(self.host_exe),
            "publish_root": str(self.publish_root),
            "host_title": self.host_title,
            "host_executable": self.host_executable,
            "host_version_exact": self.host_version_exact,
            "host_image_base": self.host_image_base,
            "planned_registry_sha256": self.planned_registry_sha256,
        }

    @classmethod
    def from_json_dict(cls, raw: Dict[str, Any]) -> "TargetPublishContext":
        return cls(
            mods_dir=Path(raw["mods_dir"]).resolve(),
            data_dir=Path(raw["data_dir"]).resolve(),
            registry_path=Path(raw["registry_path"]).resolve(),
            host_exe=Path(raw["host_exe"]).resolve(),
            publish_root=Path(raw["publish_root"]).resolve(),
            host_title=str(raw.get("host_title", TARGET_HOST_SPEC["title"])),
            host_executable=str(raw.get("host_executable", TARGET_HOST_SPEC["executable"])),
            host_version_exact=str(raw.get("host_version_exact", TARGET_HOST_SPEC["version_exact"])),
            host_image_base=str(raw.get("host_image_base", TARGET_HOST_SPEC["image_base"])),
            planned_registry_sha256=raw.get("planned_registry_sha256"),
        )


@dataclass(frozen=True)
class DerivedCacheContext:
    """Explicit cache & identity-map read/write chain avoiding silent db_dir mutation."""

    db_dir: Path
    cache_dir: Optional[Path] = None
    identity_map_path: Optional[Path] = None
    identity_map_commit_path: Optional[Path] = None
    allow_token_migration: bool = False
    persist_to_db: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "db_dir", Path(self.db_dir).resolve())
        if self.cache_dir is not None:
            object.__setattr__(self, "cache_dir", Path(self.cache_dir).resolve())
        if self.identity_map_path is not None:
            object.__setattr__(
                self, "identity_map_path", Path(self.identity_map_path).resolve()
            )
        if self.identity_map_commit_path is not None:
            object.__setattr__(
                self,
                "identity_map_commit_path",
                Path(self.identity_map_commit_path).resolve(),
            )

    def runtime_read_path(self, title: str) -> Path:
        name = f"runtime_{title.lower()}_to_cmsf2.json"
        if self.cache_dir is not None:
            cached = self.cache_dir / name
            if cached.is_file():
                return cached
        return self.db_dir / "derived" / name

    def runtime_write_path(self, title: str) -> Optional[Path]:
        name = f"runtime_{title.lower()}_to_cmsf2.json"
        if self.cache_dir is not None:
            return self.cache_dir / name
        if self.persist_to_db:
            return self.db_dir / "derived" / name
        return None

    def deps_graph_read_path(self, title: str) -> Path:
        name = f"deps_graph_{title.lower()}.json"
        if self.cache_dir is not None:
            cached = self.cache_dir / name
            if cached.is_file():
                return cached
        return self.db_dir / "derived" / name

    def deps_graph_write_path(self, title: str) -> Optional[Path]:
        name = f"deps_graph_{title.lower()}.json"
        if self.cache_dir is not None:
            return self.cache_dir / name
        if self.persist_to_db:
            return self.db_dir / "derived" / name
        return None

    def identity_map_read_path(self) -> Path:
        if self.cache_dir is not None:
            staged = self.cache_dir / "identity" / "host_token_assignments.json"
            if staged.is_file():
                return staged
        if self.identity_map_path is not None:
            return self.identity_map_path
        return self.db_dir / "identity" / "host_token_assignments.json"

    def identity_map_stage_path(self) -> Optional[Path]:
        if self.cache_dir is not None:
            return self.cache_dir / "identity" / "host_token_assignments.json"
        if self.persist_to_db:
            return (
                self.identity_map_path
                if self.identity_map_path is not None
                else (self.db_dir / "identity" / "host_token_assignments.json")
            )
        return None

    def describe(self, title: str) -> Dict[str, Any]:
        return {
            "db_dir": str(self.db_dir),
            "cache_dir": str(self.cache_dir) if self.cache_dir is not None else None,
            "runtime_read_path": str(self.runtime_read_path(title)),
            "runtime_write_path": (
                str(self.runtime_write_path(title))
                if self.runtime_write_path(title) is not None
                else None
            ),
            "deps_graph_read_path": str(self.deps_graph_read_path(title)),
            "deps_graph_write_path": (
                str(self.deps_graph_write_path(title))
                if self.deps_graph_write_path(title) is not None
                else None
            ),
            "identity_map_read_path": str(self.identity_map_read_path()),
            "identity_map_stage_path": (
                str(self.identity_map_stage_path())
                if self.identity_map_stage_path() is not None
                else None
            ),
            "identity_map_commit_path": (
                str(self.identity_map_commit_path)
                if self.identity_map_commit_path is not None
                else None
            ),
            "persist_to_db": self.persist_to_db,
        }

    def to_json_dict(self) -> Dict[str, Any]:
        return {
            "db_dir": str(self.db_dir),
            "cache_dir": str(self.cache_dir) if self.cache_dir is not None else None,
            "identity_map_path": (
                str(self.identity_map_path) if self.identity_map_path is not None else None
            ),
            "identity_map_commit_path": (
                str(self.identity_map_commit_path)
                if self.identity_map_commit_path is not None
                else None
            ),
            "allow_token_migration": self.allow_token_migration,
            "persist_to_db": self.persist_to_db,
        }

    @classmethod
    def from_json_dict(cls, raw: Dict[str, Any]) -> "DerivedCacheContext":
        return cls(
            db_dir=Path(raw["db_dir"]).resolve(),
            cache_dir=Path(raw["cache_dir"]).resolve() if raw.get("cache_dir") else None,
            identity_map_path=(
                Path(raw["identity_map_path"]).resolve()
                if raw.get("identity_map_path")
                else None
            ),
            identity_map_commit_path=(
                Path(raw["identity_map_commit_path"]).resolve()
                if raw.get("identity_map_commit_path")
                else None
            ),
            allow_token_migration=bool(raw.get("allow_token_migration", False)),
            persist_to_db=bool(raw.get("persist_to_db", False)),
        )
