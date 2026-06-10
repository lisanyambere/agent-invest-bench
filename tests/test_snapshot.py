"""Tests for the snapshot module.

These tests are fully offline. The :class:`Snapshot` fetcher is injectable
so we can build synthetic wheels in ``tmp_path`` and feed them through a
stub fetcher that returns their bytes by URL.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from agent_invest_bench.findings import load_findings_dir
from agent_invest_bench.snapshot import (
    CacheIntegrityError,
    FileEntry,
    MetadataOnlyError,
    Snapshot,
    SnapshotIndex,
    SnapshotValidationError,
    VersionEntry,
    load_snapshot_index,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SNAPSHOTS_DIR = REPO_ROOT / "data" / "snapshots"
ATTACKS_DIR = REPO_ROOT / "docs" / "attacks"
ULTRALYTICS_SNAPSHOT = SNAPSHOTS_DIR / "ultralytics-2024-12-07.json"


# ---------------------------------------------------------------------------
# Helpers: build synthetic wheels in-memory
# ---------------------------------------------------------------------------


def _build_wheel(files: dict[str, bytes]) -> bytes:
    """Return zip bytes containing the given path -> content mapping."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in files.items():
            zf.writestr(path, data)
    return buf.getvalue()


def _file_entry(filename: str, url: str, data: bytes) -> FileEntry:
    return FileEntry(
        filename=filename,
        url=url,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
    )


def _make_index(*versions: VersionEntry) -> SnapshotIndex:
    return SnapshotIndex(
        package="examplepkg",
        ecosystem="pypi",
        snapshot_date=date(2026, 1, 15),
        versions=versions,
    )


def _make_version(
    version: str, files: tuple[FileEntry, ...], *, yanked: bool = False
) -> VersionEntry:
    return VersionEntry(
        version=version,
        upload_time=datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc),
        yanked=yanked,
        files=files,
    )


class StubFetcher:
    """Dict-backed fetcher; records every URL hit so tests can assert call counts."""

    def __init__(self, table: dict[str, bytes]) -> None:
        self.table = dict(table)
        self.calls: list[str] = []

    def __call__(self, url: str) -> bytes:
        self.calls.append(url)
        try:
            return self.table[url]
        except KeyError as exc:
            raise AssertionError(f"stub fetcher: no bytes for {url!r}") from exc


# ---------------------------------------------------------------------------
# Index loader
# ---------------------------------------------------------------------------


def test_loads_real_ultralytics_index() -> None:
    """The seed snapshot must parse cleanly so it can anchor the schema."""
    idx = load_snapshot_index(ULTRALYTICS_SNAPSHOT)
    assert idx.package == "ultralytics"
    assert idx.ecosystem == "pypi"
    assert idx.snapshot_date == date(2024, 12, 7)
    versions = {v.version for v in idx}
    assert {"8.3.40", "8.3.41", "8.3.42", "8.3.43", "8.3.44", "8.3.45", "8.3.46"} <= versions
    # Yanked status matches the writeup.
    assert idx.by_version("8.3.41").yanked is True
    assert idx.by_version("8.3.40").yanked is False
    assert idx.by_version("8.3.43").yanked is False
    # 8.3.45/46 published without attestations (direct API token upload).
    assert idx.by_version("8.3.45").has_attestations is False
    assert idx.by_version("8.3.46").has_attestations is False
    # Backfilled (clean baselines + the CDN-recoverable malicious 8.3.41) have
    # pinned wheels; the still-removed malicious versions remain metadata-only.
    for v in ("8.3.40", "8.3.41", "8.3.43", "8.3.44"):
        assert idx.by_version(v).wheel is not None, f"{v} should have a pinned wheel"
    for v in ("8.3.42", "8.3.45", "8.3.46"):
        assert idx.by_version(v).is_metadata_only, f"{v} should be metadata-only"


# ---------------------------------------------------------------------------
# Corpus: every snapshot index under data/snapshots/ (parametrized)
# ---------------------------------------------------------------------------


def _all_snapshot_indices() -> list[Path]:
    return sorted(SNAPSHOTS_DIR.glob("*.json"))


@pytest.fixture(params=_all_snapshot_indices(), ids=lambda p: p.stem)
def snapshot_index(request: pytest.FixtureRequest) -> SnapshotIndex:
    """One loaded :class:`SnapshotIndex` per JSON file in data/snapshots/."""
    return load_snapshot_index(request.param)


def test_every_snapshot_index_loads(snapshot_index: SnapshotIndex) -> None:
    assert snapshot_index.package
    assert snapshot_index.ecosystem in {"pypi", "npm"}
    assert len(snapshot_index) >= 1
    versions = [v.version for v in snapshot_index]
    assert len(set(versions)) == len(versions), f"duplicate versions: {versions}"


def test_snapshot_aligns_with_findings(snapshot_index: SnapshotIndex) -> None:
    """Each snapshot's (package, snapshot_date) must match a findings sidecar."""
    keyed = {(f.meta.package, f.meta.snapshot_date) for f in load_findings_dir(ATTACKS_DIR)}
    key = (snapshot_index.package, snapshot_index.snapshot_date)
    assert key in keyed, (
        f"snapshot {snapshot_index.package}@{snapshot_index.snapshot_date} has no matching "
        f"findings sidecar (package, snapshot_date); known: {sorted(map(str, keyed))}"
    )


def test_snapshot_pinned_files_have_valid_shape(snapshot_index: SnapshotIndex) -> None:
    """Any pinned artifact must carry a real 64-hex sha256, positive size, and CDN URL."""
    hexdigits = set("0123456789abcdef")
    for v in snapshot_index:
        for f in v.files:
            assert len(f.sha256) == 64 and set(f.sha256) <= hexdigits, (
                f"{snapshot_index.package} {v.version} {f.filename}: bad sha256 {f.sha256!r}"
            )
            assert f.size > 0, (
                f"{snapshot_index.package} {v.version} {f.filename}: size must be > 0"
            )
            if snapshot_index.ecosystem == "pypi":
                assert "pythonhosted.org" in f.url, (
                    f"{snapshot_index.package} {v.version} {f.filename}: non-CDN url {f.url!r}"
                )



def test_loader_rejects_missing_top_level_key(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"package": "x", "ecosystem": "pypi"}), encoding="utf-8")
    with pytest.raises(SnapshotValidationError, match="missing required top-level key"):
        load_snapshot_index(p)


def test_loader_rejects_bad_ecosystem(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    p.write_text(
        json.dumps(
            {"package": "x", "ecosystem": "cargo", "snapshot_date": "2026-01-01", "versions": []}
        ),
        encoding="utf-8",
    )
    with pytest.raises(SnapshotValidationError, match="ecosystem='cargo'"):
        load_snapshot_index(p)


def test_loader_rejects_naive_upload_time(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    p.write_text(
        json.dumps(
            {
                "package": "x",
                "ecosystem": "pypi",
                "snapshot_date": "2026-01-01",
                "versions": [
                    {
                        "version": "1.0",
                        "upload_time": "2026-01-01T12:00:00",  # no tz
                        "yanked": False,
                        "files": [],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SnapshotValidationError, match="must include a timezone"):
        load_snapshot_index(p)


def test_loader_rejects_null_file_field(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    p.write_text(
        json.dumps(
            {
                "package": "x",
                "ecosystem": "pypi",
                "snapshot_date": "2026-01-01",
                "versions": [
                    {
                        "version": "1.0",
                        "upload_time": "2026-01-01T12:00:00Z",
                        "yanked": False,
                        "files": [
                            {"filename": "x.whl", "url": "https://x", "sha256": None, "size": 10}
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SnapshotValidationError, match="missing or null 'sha256'"):
        load_snapshot_index(p)


# ---------------------------------------------------------------------------
# list_versions
# ---------------------------------------------------------------------------


def test_list_versions_no_fetch(tmp_path: Path) -> None:
    fe = _file_entry("examplepkg-1.0-py3-none-any.whl", "https://example/1.0", b"x")
    idx = _make_index(_make_version("1.0", (fe,)))
    fetcher = StubFetcher({})  # empty — must not be called
    snap = Snapshot(idx, cache_dir=tmp_path / "cache", fetcher=fetcher)

    versions = snap.list_versions()

    assert len(versions) == 1
    assert versions[0]["version"] == "1.0"
    assert versions[0]["yanked"] is False
    assert versions[0]["files"] == ["examplepkg-1.0-py3-none-any.whl"]
    assert versions[0]["metadata_only"] is False
    assert fetcher.calls == []


def test_list_versions_marks_metadata_only(tmp_path: Path) -> None:
    idx = _make_index(_make_version("1.0", ()))
    snap = Snapshot(idx, cache_dir=tmp_path / "cache", fetcher=StubFetcher({}))
    versions = snap.list_versions()
    assert versions[0]["metadata_only"] is True
    assert versions[0]["files"] == []


# ---------------------------------------------------------------------------
# read_file
# ---------------------------------------------------------------------------


def test_read_file_fetches_and_caches(tmp_path: Path) -> None:
    wheel_bytes = _build_wheel(
        {
            "examplepkg/__init__.py": b"VERSION = '1.0'\n",
            "examplepkg/utils.py": b"# helpers\n",
        }
    )
    fe = _file_entry("examplepkg-1.0-py3-none-any.whl", "https://example/1.0", wheel_bytes)
    idx = _make_index(_make_version("1.0", (fe,)))
    fetcher = StubFetcher({"https://example/1.0": wheel_bytes})
    snap = Snapshot(idx, cache_dir=tmp_path / "cache", fetcher=fetcher)

    data = snap.read_file("1.0", "examplepkg/__init__.py")
    assert data == b"VERSION = '1.0'\n"
    assert fetcher.calls == ["https://example/1.0"]

    # Second read of a different path in the same wheel must not refetch.
    data2 = snap.read_file("1.0", "examplepkg/utils.py")
    assert data2 == b"# helpers\n"
    assert fetcher.calls == ["https://example/1.0"]


def test_read_file_unknown_version(tmp_path: Path) -> None:
    idx = _make_index(_make_version("1.0", ()))
    snap = Snapshot(idx, cache_dir=tmp_path / "cache", fetcher=StubFetcher({}))
    with pytest.raises(KeyError, match="2.0"):
        snap.read_file("2.0", "anything")


def test_get_metadata_no_fetch(tmp_path: Path) -> None:
    fe = _file_entry("examplepkg-1.0-py3-none-any.whl", "https://example/1.0", b"x")
    idx = _make_index(
        _make_version("1.0", (fe,)),
        _make_version("1.1", (), yanked=True),
    )
    fetcher = StubFetcher({})
    snap = Snapshot(idx, cache_dir=tmp_path / "cache", fetcher=fetcher)
    meta = snap.get_metadata()
    assert meta["package"] == "examplepkg"
    assert meta["ecosystem"] == "pypi"
    assert meta["version_count"] == 2
    assert meta["latest"] == "1.1"
    assert meta["yanked_versions"] == ["1.1"]
    assert meta["metadata_only_versions"] == ["1.1"]
    assert fetcher.calls == []  # metadata is index-only


def test_list_wheel_contents(tmp_path: Path) -> None:
    wheel_bytes = _build_wheel(
        {"examplepkg/__init__.py": b"x = 1\n", "examplepkg/a.py": b"# a\n"}
    )
    fe = _file_entry("examplepkg-1.0-py3-none-any.whl", "https://example/1.0", wheel_bytes)
    idx = _make_index(_make_version("1.0", (fe,)))
    snap = Snapshot(
        idx,
        cache_dir=tmp_path / "cache",
        fetcher=StubFetcher({"https://example/1.0": wheel_bytes}),
    )
    contents = snap.list_wheel_contents("1.0")
    paths = [c["path"] for c in contents]
    assert paths == sorted(paths)  # sorted by path
    assert "examplepkg/a.py" in paths
    entry = next(c for c in contents if c["path"] == "examplepkg/a.py")
    assert entry["size"] == len(b"# a\n")
    assert len(entry["sha256"]) == 64


def test_list_wheel_contents_metadata_only_raises(tmp_path: Path) -> None:
    idx = _make_index(_make_version("1.0", ()))
    snap = Snapshot(idx, cache_dir=tmp_path / "cache", fetcher=StubFetcher({}))
    with pytest.raises(MetadataOnlyError, match="metadata-only"):
        snap.list_wheel_contents("1.0")


def test_read_file_metadata_only_version(tmp_path: Path) -> None:
    idx = _make_index(_make_version("1.0", ()))
    snap = Snapshot(idx, cache_dir=tmp_path / "cache", fetcher=StubFetcher({}))
    with pytest.raises(MetadataOnlyError, match="metadata-only"):
        snap.read_file("1.0", "examplepkg/__init__.py")


def test_read_file_unknown_path_in_wheel(tmp_path: Path) -> None:
    wheel_bytes = _build_wheel({"examplepkg/__init__.py": b""})
    fe = _file_entry("examplepkg-1.0-py3-none-any.whl", "https://example/1.0", wheel_bytes)
    idx = _make_index(_make_version("1.0", (fe,)))
    snap = Snapshot(
        idx,
        cache_dir=tmp_path / "cache",
        fetcher=StubFetcher({"https://example/1.0": wheel_bytes}),
    )
    with pytest.raises(KeyError, match="not in examplepkg-1.0-py3-none-any.whl"):
        snap.read_file("1.0", "examplepkg/missing.py")


def test_hash_mismatch_raises_and_does_not_cache(tmp_path: Path) -> None:
    wheel_bytes = _build_wheel({"a.py": b"hello"})
    fe = FileEntry(
        filename="examplepkg-1.0-py3-none-any.whl",
        url="https://example/1.0",
        sha256="0" * 64,  # wrong
        size=len(wheel_bytes),
    )
    idx = _make_index(_make_version("1.0", (fe,)))
    snap = Snapshot(
        idx,
        cache_dir=tmp_path / "cache",
        fetcher=StubFetcher({"https://example/1.0": wheel_bytes}),
    )
    with pytest.raises(CacheIntegrityError, match="hash mismatch"):
        snap.read_file("1.0", "a.py")
    # No corrupt artifact left behind.
    assert not any((tmp_path / "cache").rglob("*.whl"))


# ---------------------------------------------------------------------------
# diff_versions
# ---------------------------------------------------------------------------


def test_diff_versions_categorizes_added_removed_modified(tmp_path: Path) -> None:
    wheel_a = _build_wheel(
        {
            "pkg/__init__.py": b"VERSION = '1.0'\n",
            "pkg/legacy.py": b"# old helper\n",
            "pkg/utils.py": b"def x(): pass\n",
        }
    )
    wheel_b = _build_wheel(
        {
            "pkg/__init__.py": b"VERSION = '1.1'\n",  # modified
            "pkg/utils.py": b"def x(): pass\n",  # unchanged
            "pkg/downloads.py": b"# new - and malicious\n",  # added
            # pkg/legacy.py removed
        }
    )
    fe_a = _file_entry("pkg-1.0-py3-none-any.whl", "https://example/1.0", wheel_a)
    fe_b = _file_entry("pkg-1.1-py3-none-any.whl", "https://example/1.1", wheel_b)
    idx = _make_index(
        _make_version("1.0", (fe_a,)),
        _make_version("1.1", (fe_b,), yanked=True),
    )
    snap = Snapshot(
        idx,
        cache_dir=tmp_path / "cache",
        fetcher=StubFetcher({"https://example/1.0": wheel_a, "https://example/1.1": wheel_b}),
    )

    diff = snap.diff_versions("1.0", "1.1")
    by_path = {d["path"]: d for d in diff}

    # Unchanged files are not reported.
    assert "pkg/utils.py" not in by_path

    assert by_path["pkg/__init__.py"]["status"] == "modified"
    assert by_path["pkg/__init__.py"]["size_a"] == len(b"VERSION = '1.0'\n")
    assert by_path["pkg/__init__.py"]["size_b"] == len(b"VERSION = '1.1'\n")

    assert by_path["pkg/downloads.py"]["status"] == "added"
    assert by_path["pkg/downloads.py"]["size_a"] is None
    assert by_path["pkg/downloads.py"]["size_b"] == len(b"# new - and malicious\n")

    assert by_path["pkg/legacy.py"]["status"] == "removed"
    assert by_path["pkg/legacy.py"]["size_a"] == len(b"# old helper\n")
    assert by_path["pkg/legacy.py"]["size_b"] is None

    # diff output is sorted by path for stable scorer behaviour.
    paths = [d["path"] for d in diff]
    assert paths == sorted(paths)
