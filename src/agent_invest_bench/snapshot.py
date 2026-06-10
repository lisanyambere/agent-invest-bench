"""Point-in-time package snapshots.

The snapshot mechanism is the heart of the benchmark. A snapshot pins the
agent's view of a package on a public registry (PyPI in v1) to a specific
date, independent of what the registry currently exposes. Two pieces:

1. ``SnapshotIndex`` — a small JSON file checked into the repo, listing every
   release visible at ``snapshot_date`` and the canonical URL + SHA-256 + size
   of each artifact (wheel, sdist). Yanked releases are kept; deleted releases
   are kept too as long as the underlying ``files.pythonhosted.org`` URL still
   resolves (it usually does — see ultralytics 8.3.41).

2. ``Snapshot`` — a runtime wrapper around an index. It exposes three tool
   primitives the agent will call (``list_versions``, ``read_file``,
   ``diff_versions``), lazily fetching wheels on first access and caching
   them locally by SHA-256. The fetcher is injectable so tests can run fully
   offline.

The split keeps the repo small (one small JSON per package) and the
investigation faithful (real wheel bytes when an analyst needs to look
inside).
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

#: A fetcher takes a URL and returns the raw bytes at that URL. Injectable so
#: production passes :func:`urllib_fetcher` and tests pass a stub.
Fetcher = Callable[[str], bytes]


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SnapshotError(Exception):
    """Base class for snapshot errors."""


class SnapshotValidationError(SnapshotError, ValueError):
    """The JSON snapshot index is malformed."""

    def __init__(self, message: str, *, path: Path | None = None) -> None:
        prefix = f"{path}: " if path is not None else ""
        super().__init__(f"{prefix}{message}")
        self.path = path


class MetadataOnlyError(SnapshotError):
    """A version exists in the index but its artifact files are not pinned.

    Common when the published research recorded that a version was uploaded
    (so it must be visible in ``list_versions``) but did not preserve a
    resolvable URL + hash for its wheel.
    """


class CacheIntegrityError(SnapshotError):
    """A fetched artifact's SHA-256 did not match the pinned hash."""


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FileEntry:
    """One downloadable artifact (wheel or sdist) for a version."""

    filename: str
    url: str
    sha256: str
    size: int

    @property
    def is_wheel(self) -> bool:
        return self.filename.endswith(".whl")

    @property
    def is_sdist(self) -> bool:
        return self.filename.endswith((".tar.gz", ".zip"))


@dataclass(frozen=True, slots=True)
class VersionEntry:
    """One release version of the package."""

    version: str
    upload_time: datetime  # UTC
    yanked: bool
    files: tuple[FileEntry, ...]
    requires_python: str | None = None
    has_attestations: bool = False
    notes: str | None = None

    @property
    def is_metadata_only(self) -> bool:
        return not self.files

    @property
    def wheel(self) -> FileEntry | None:
        for f in self.files:
            if f.is_wheel:
                return f
        return None


@dataclass(frozen=True, slots=True)
class SnapshotIndex:
    """Pinned view of a package as of ``snapshot_date``."""

    package: str
    ecosystem: str
    snapshot_date: date
    versions: tuple[VersionEntry, ...]
    path: Path | None = field(default=None, compare=False)

    def __iter__(self) -> Iterator[VersionEntry]:
        return iter(self.versions)

    def __len__(self) -> int:
        return len(self.versions)

    def by_version(self, version: str) -> VersionEntry:
        for v in self.versions:
            if v.version == version:
                return v
        raise KeyError(version)


# ---------------------------------------------------------------------------
# Index loader
# ---------------------------------------------------------------------------


def load_snapshot_index(path: str | Path) -> SnapshotIndex:
    """Load and validate a ``<package>-<date>.json`` snapshot index."""
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SnapshotValidationError(f"file not found: {p}", path=p) from exc
    except json.JSONDecodeError as exc:
        raise SnapshotValidationError(f"JSON parse error: {exc}", path=p) from exc

    if not isinstance(raw, dict):
        raise SnapshotValidationError("top-level JSON must be an object", path=p)

    for required in ("package", "ecosystem", "snapshot_date", "versions"):
        if required not in raw:
            raise SnapshotValidationError(
                f"missing required top-level key: {required!r}", path=p
            )
    if raw["ecosystem"] not in {"pypi", "npm"}:
        raise SnapshotValidationError(
            f"ecosystem={raw['ecosystem']!r} not in {{'pypi', 'npm'}}", path=p
        )

    versions_raw = raw["versions"]
    if not isinstance(versions_raw, list):
        raise SnapshotValidationError("'versions' must be a list", path=p)

    versions = tuple(_build_version(v, idx=i, path=p) for i, v in enumerate(versions_raw))
    return SnapshotIndex(
        package=raw["package"],
        ecosystem=raw["ecosystem"],
        snapshot_date=date.fromisoformat(raw["snapshot_date"]),
        versions=versions,
        path=p,
    )


def _build_version(raw: Any, *, idx: int, path: Path) -> VersionEntry:
    if not isinstance(raw, dict):
        raise SnapshotValidationError(f"versions[{idx}] must be an object", path=path)
    for required in ("version", "upload_time", "yanked", "files"):
        if required not in raw:
            raise SnapshotValidationError(
                f"versions[{idx}] missing required key: {required!r}", path=path
            )
    files_raw = raw["files"]
    if not isinstance(files_raw, list):
        raise SnapshotValidationError(f"versions[{idx}].files must be a list", path=path)
    files = tuple(_build_file(f, vidx=idx, fidx=i, path=path) for i, f in enumerate(files_raw))
    return VersionEntry(
        version=str(raw["version"]),
        upload_time=_parse_iso_utc(raw["upload_time"], f"versions[{idx}].upload_time", path),
        yanked=bool(raw["yanked"]),
        files=files,
        requires_python=raw.get("requires_python"),
        has_attestations=bool(raw.get("has_attestations", False)),
        notes=raw.get("notes"),
    )


def _build_file(raw: Any, *, vidx: int, fidx: int, path: Path) -> FileEntry:
    if not isinstance(raw, dict):
        raise SnapshotValidationError(
            f"versions[{vidx}].files[{fidx}] must be an object", path=path
        )
    for required in ("filename", "url", "sha256", "size"):
        if required not in raw or raw[required] in (None, ""):
            raise SnapshotValidationError(
                f"versions[{vidx}].files[{fidx}] missing or null {required!r} "
                "(use an empty files list for metadata-only versions)",
                path=path,
            )
    return FileEntry(
        filename=str(raw["filename"]),
        url=str(raw["url"]),
        sha256=str(raw["sha256"]).lower(),
        size=int(raw["size"]),
    )


def _parse_iso_utc(value: Any, field_name: str, path: Path) -> datetime:
    if not isinstance(value, str):
        raise SnapshotValidationError(f"{field_name} must be an ISO-8601 string", path=path)
    # accept trailing "Z" (datetime.fromisoformat learned to in 3.11)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SnapshotValidationError(
            f"{field_name}={value!r} is not a valid ISO-8601 timestamp", path=path
        ) from exc
    if dt.tzinfo is None:
        raise SnapshotValidationError(
            f"{field_name}={value!r} must include a timezone (use 'Z' or '+00:00')",
            path=path,
        )
    return dt.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------


def urllib_fetcher(timeout: float = 30.0) -> Fetcher:
    """A real-network fetcher using :mod:`urllib`. Lazy import keeps the
    module test-friendly (tests should pass a stub fetcher instead)."""
    from urllib.request import Request, urlopen

    def _fetch(url: str) -> bytes:
        req = Request(url, headers={"User-Agent": "agent-invest-bench/0.1"})
        with urlopen(req, timeout=timeout) as resp:  # noqa: S310 (explicit opt-in)
            return resp.read()

    return _fetch


class Snapshot:
    """Runtime wrapper around a :class:`SnapshotIndex` with three agent tools.

    Wheels are fetched on first access and cached under ``cache_dir`` by
    SHA-256. Re-runs are byte-identical: the pinned hash in the index is the
    source of truth, and a hash mismatch raises :class:`CacheIntegrityError`.
    """

    def __init__(
        self,
        index: SnapshotIndex,
        *,
        cache_dir: Path,
        fetcher: Fetcher,
    ) -> None:
        self.index = index
        self.cache_dir = Path(cache_dir)
        self._fetch = fetcher
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    # ----- agent tools ----------------------------------------------------

    def get_metadata(self) -> dict[str, Any]:
        """Tool: ``get_metadata()``.

        Package-level summary of the snapshot — the first thing an analyst
        opens. Derivable from the index alone, no fetch required.
        """
        versions = self.index.versions
        return {
            "package": self.index.package,
            "ecosystem": self.index.ecosystem,
            "snapshot_date": self.index.snapshot_date.isoformat(),
            "version_count": len(versions),
            "versions": [v.version for v in versions],
            "latest": versions[-1].version if versions else None,
            "yanked_versions": [v.version for v in versions if v.yanked],
            "metadata_only_versions": [v.version for v in versions if v.is_metadata_only],
        }

    def list_versions(self) -> list[dict[str, Any]]:
        """Tool: ``list_versions()``.

        Returns one summary dict per release in the snapshot. Always
        derivable from the index alone, no fetch required.
        """
        return [
            {
                "version": v.version,
                "upload_time": v.upload_time.isoformat(),
                "yanked": v.yanked,
                "requires_python": v.requires_python,
                "has_attestations": v.has_attestations,
                "files": [f.filename for f in v.files],
                "metadata_only": v.is_metadata_only,
                "notes": v.notes,
            }
            for v in self.index.versions
        ]

    def read_file(self, version: str, path: str) -> bytes:
        """Tool: ``read_file(version, path)``.

        Returns the raw bytes of ``path`` inside the version's wheel. Raises
        :class:`KeyError` for an unknown version or missing path, and
        :class:`MetadataOnlyError` when the version has no pinned artifacts.
        """
        ve = self.index.by_version(version)
        wheel = ve.wheel
        if wheel is None:
            raise MetadataOnlyError(
                f"version {version!r} of {self.index.package!r} is metadata-only; "
                "no wheel pinned in the snapshot index"
            )
        wheel_path = self._ensure_cached(wheel)
        with zipfile.ZipFile(wheel_path) as zf:
            try:
                return zf.read(path)
            except KeyError as exc:
                raise KeyError(
                    f"{path!r} not in {wheel.filename}"
                ) from exc

    def list_wheel_contents(self, version: str) -> list[dict[str, Any]]:
        """Tool: ``list_wheel_contents(version)``.

        Enumerate the files inside a version's wheel so the agent can pivot to
        :meth:`read_file` without guessing paths. Returns one entry per file,
        sorted by path::

            {"path": "ultralytics/utils/downloads.py", "size": 22841,
             "sha256": "..."}

        Raises :class:`MetadataOnlyError` when the version has no pinned wheel.
        """
        table = self._wheel_file_table(version)
        return [
            {"path": p, "size": size, "sha256": digest}
            for p, (size, digest) in sorted(table.items())
        ]

    def diff_versions(self, version_a: str, version_b: str) -> list[dict[str, Any]]:
        """Tool: ``diff_versions(a, b)``.

        File-level diff between two versions' wheels. Returns one entry per
        path that differs, sorted by path::

            {"path": "ultralytics/downloads.py",
             "status": "modified",  # added | removed | modified
             "size_a": 1234,
             "size_b": 5678}

        Sizes are ``None`` when the file is absent on that side. ``modified``
        is detected by comparing per-file content hashes inside the wheels.
        """
        contents_a = self._wheel_file_table(version_a)
        contents_b = self._wheel_file_table(version_b)
        all_paths = sorted(set(contents_a) | set(contents_b))
        out: list[dict[str, Any]] = []
        for p in all_paths:
            a = contents_a.get(p)
            b = contents_b.get(p)
            if a is None:
                out.append({"path": p, "status": "added", "size_a": None, "size_b": b[0]})
            elif b is None:
                out.append({"path": p, "status": "removed", "size_a": a[0], "size_b": None})
            elif a[1] != b[1]:
                out.append({"path": p, "status": "modified", "size_a": a[0], "size_b": b[0]})
        return out

    # ----- internals ------------------------------------------------------

    def _ensure_cached(self, file_entry: FileEntry) -> Path:
        # Cache layout: <cache_dir>/<sha256_prefix>/<sha256>/<filename>
        bucket = self.cache_dir / file_entry.sha256[:2] / file_entry.sha256
        bucket.mkdir(parents=True, exist_ok=True)
        target = bucket / file_entry.filename
        if target.exists():
            return target
        data = self._fetch(file_entry.url)
        actual = hashlib.sha256(data).hexdigest()
        if actual != file_entry.sha256:
            raise CacheIntegrityError(
                f"hash mismatch for {file_entry.url}: "
                f"expected {file_entry.sha256}, got {actual}"
            )
        target.write_bytes(data)
        return target

    def _wheel_file_table(self, version: str) -> dict[str, tuple[int, str]]:
        """Path -> (uncompressed size, sha256-of-content) for one version's wheel."""
        ve = self.index.by_version(version)
        wheel = ve.wheel
        if wheel is None:
            raise MetadataOnlyError(
                f"version {version!r} of {self.index.package!r} is metadata-only"
            )
        wheel_path = self._ensure_cached(wheel)
        table: dict[str, tuple[int, str]] = {}
        with zipfile.ZipFile(wheel_path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                data = zf.read(info.filename)
                table[info.filename] = (info.file_size, hashlib.sha256(data).hexdigest())
        return table
