#!/usr/bin/env python3
"""Backfill snapshot ``files[]`` entries (url + sha256 + size) for a PyPI package.

The snapshot index (``data/snapshots/<pkg>-<date>.json``) pins, per artifact,
four fields the agent's ``read_file`` / ``diff_versions`` tools need:
``filename``, ``url``, ``sha256``, ``size``. For releases still live on PyPI
these come straight from the Warehouse JSON. For *removed* releases (every
malicious version in the corpus) the live API 404s, so the fields have to be
recovered from archival sources.

Conceptual core: ``files.pythonhosted.org`` is **content-addressed** — an
artifact's URL path is derived from its blake2b-256 digest::

    files.pythonhosted.org/packages/{b2[0:2]}/{b2[2:4]}/{b2[4:]}/{filename}

Deleting a release drops the metadata *record* from Warehouse but does not
necessarily purge the *blob* from the CDN. So the only thing we ever have to
hunt is a resolving URL (equivalently, the blake2b path); ``sha256`` and
``size`` are then just computed from the bytes.

Sourcing ladder (in priority order; stops at the first that yields files):

  1. **live PyPI Warehouse JSON** — ``pypi.org/pypi/<pkg>/<ver>/json``.
     Metadata only, no artifact download. Works for non-removed releases.
  2. **Wayback capture of that JSON** — enumerated via the CDX API and fetched
     with the ``id_`` raw modifier. Metadata only, no artifact download.
     Recovers url + sha256 + size frozen at capture time for removed releases.
  3. **direct CDN fetch** — opt-in via ``--allow-download``; needs an explicit
     ``--url`` (or one reconstructed from a known blake2b via ``files_url``).
     Bytes are held in memory, hashed, optionally verified against an expected
     digest, and discarded unless ``--keep``.

Safety posture (these artifacts are real malware):

  * Default is **metadata-only**. Rungs 1 and 2 never download the artifact;
    they read the registry's own recorded hash. Prefer them.
  * Rung 3 downloads bytes but **never installs or imports** them. A wheel is
    an inert ZIP here: we hash the bytes and throw them away. The payloads in
    this corpus only fire on ``pip install`` / ``import``, neither of which
    this script does.
  * Not covered by the ladder but useful when both archives miss a release
    (e.g. the short-lived 2026 TeamPCP wheels): BigQuery
    ``bigquery-public-data.pypi.distribution_metadata`` retains
    ``path`` / ``sha256_digest`` / ``blake2_256_digest`` / ``size`` for many
    deleted files. Feed a recovered blake2b to ``files_url`` to rebuild the URL.

Usage::

    # metadata-only (safe default) — recover whatever is in PyPI / Wayback
    python scripts/backfill.py ultralytics 8.3.43 8.3.42 8.3.45

    # patch the snapshot index in place (only versions present in it are touched)
    python scripts/backfill.py ultralytics 8.3.43 --write data/snapshots/ultralytics-2024-12-07.json

    # last resort: fetch a known-malicious blob to fingerprint it (single version)
    python scripts/backfill.py ultralytics 8.3.41 --allow-download \\
        --url https://files.pythonhosted.org/packages/d0/99/.../ultralytics-8.3.41-py3-none-any.whl
"""

from __future__ import annotations

import argparse
import http.client
import json
import sys
import time
from dataclasses import dataclass
from hashlib import sha256 as _sha256
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

USER_AGENT = "agent-invest-bench-backfill/0.1"
PYPI_JSON = "https://pypi.org/pypi/{pkg}/{ver}/json"
WAYBACK_CDX = (
    "http://web.archive.org/cdx/search/cdx"
    "?url=pypi.org/pypi/{pkg}/{ver}/json"
    "&output=json&filter=statuscode:200&collapse=digest&limit=10"
)
WAYBACK_RAW = "http://web.archive.org/web/{ts}id_/https://pypi.org/pypi/{pkg}/{ver}/json"
FILES_HOST = "https://files.pythonhosted.org/packages/{a}/{b}/{rest}/{filename}"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WheelFile:
    """One recovered artifact, normalized to the snapshot ``files[]`` schema."""

    filename: str
    url: str
    sha256: str
    size: int
    blake2b_256: str | None = None

    def to_index_entry(self) -> dict[str, object]:
        # Only the four schema fields land in the index; blake2b is side info.
        return {
            "filename": self.filename,
            "url": self.url,
            "sha256": self.sha256,
            "size": self.size,
        }


@dataclass(frozen=True)
class VersionRecord:
    """The outcome of backfilling one version: which rung answered + its files."""

    version: str
    source: str
    files: list[WheelFile]
    upload_time: str | None = None
    yanked: bool | None = None
    downloaded: bool = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

#: Network errors that are worth retrying / treating as "source unavailable"
#: rather than fatal. Excludes :class:`HTTPError` (a real HTTP status, handled
#: explicitly so 404 can mean "removed"). ``OSError`` covers socket timeouts and
#: connection resets; ``http.client.HTTPException`` covers partial reads.
_TRANSIENT = (URLError, OSError, http.client.HTTPException)


def _get(url: str, timeout: float = 20.0, retries: int = 3, backoff: float = 1.5) -> bytes:
    """GET ``url`` with retries on transient network errors.

    ``HTTPError`` (a real HTTP status like 404) is *not* retried — it is
    re-raised so callers can distinguish "removed" (404) from "flaky". Socket
    resets, timeouts, and partial reads are retried with exponential backoff.
    """
    req = Request(url, headers={"User-Agent": USER_AGENT})
    last: Exception | None = None
    for attempt in range(retries):
        try:
            with urlopen(req, timeout=timeout) as resp:  # noqa: S310 (explicit opt-in)
                return resp.read()
        except HTTPError:
            raise
        except _TRANSIENT as exc:
            last = exc
            if attempt < retries - 1:
                time.sleep(backoff**attempt)
    raise last if last is not None else RuntimeError(f"unreachable: {url}")


def files_url(filename: str, blake2b_256: str) -> str:
    """Reconstruct the canonical CDN URL from a filename + blake2b-256 digest.

    Useful when BigQuery / an IoC table yields a blake2b but no URL.
    """
    b = blake2b_256.lower()
    return FILES_HOST.format(a=b[:2], b=b[2:4], rest=b[4:], filename=filename)


def parse_warehouse_json(raw: bytes, version: str, source: str) -> VersionRecord:
    """Parse a Warehouse ``/<pkg>/<ver>/json`` body into a :class:`VersionRecord`."""
    data = json.loads(raw)
    files: list[WheelFile] = []
    upload_time: str | None = None
    yanked: bool | None = None
    for u in data.get("urls", []):
        digests = u.get("digests", {})
        files.append(
            WheelFile(
                filename=u["filename"],
                url=u["url"],
                sha256=str(digests.get("sha256", "")).lower(),
                size=int(u["size"]),
                blake2b_256=digests.get("blake2b_256"),
            )
        )
        upload_time = upload_time or u.get("upload_time_iso_8601")
        if yanked is None:
            yanked = u.get("yanked")
    return VersionRecord(
        version=version, source=source, files=files, upload_time=upload_time, yanked=yanked
    )


# ---------------------------------------------------------------------------
# Sourcing ladder
# ---------------------------------------------------------------------------


def fetch_live_pypi(pkg: str, ver: str) -> VersionRecord | None:
    """Rung 1: live Warehouse JSON. Returns ``None`` if the release is removed (404)."""
    try:
        raw = _get(PYPI_JSON.format(pkg=pkg, ver=ver))
    except HTTPError as exc:
        if exc.code != 404:
            print(f"  live-pypi HTTP {exc.code}; falling through", file=sys.stderr)
        return None
    except _TRANSIENT as exc:
        print(f"  live-pypi unavailable ({exc}); falling through", file=sys.stderr)
        return None
    rec = parse_warehouse_json(raw, ver, "live-pypi")
    return rec if rec.files else None


def fetch_wayback(pkg: str, ver: str) -> VersionRecord | None:
    """Rung 2: a Wayback capture of the Warehouse JSON, via the CDX index."""
    try:
        cdx_raw = _get(WAYBACK_CDX.format(pkg=pkg, ver=ver))
    except (HTTPError, *_TRANSIENT):
        return None
    try:
        rows = json.loads(cdx_raw or b"[]")
    except json.JSONDecodeError:
        return None
    # rows[0] is the column header; data rows are [urlkey, timestamp, original, ...].
    for row in rows[1:]:
        try:
            ts = row[1]
            raw = _get(WAYBACK_RAW.format(ts=ts, pkg=pkg, ver=ver))
            rec = parse_warehouse_json(raw, ver, f"wayback@{ts}")
        except (HTTPError, *_TRANSIENT, json.JSONDecodeError, KeyError, IndexError):
            continue
        if rec.files:
            return rec
    return None


def fetch_direct(
    url: str, ver: str, *, expected_sha256: str | None = None, keep: Path | None = None
) -> VersionRecord:
    """Rung 3: download the artifact, hash it in memory, discard (or ``keep``).

    Never installs or imports. The bytes only ever reach :func:`hashlib.sha256`
    (and, if ``keep`` is set, a labelled quarantine file for manual review).
    """
    print(
        f"  ! downloading known artifact bytes for {ver} to fingerprint "
        "(held in memory, not installed/imported)",
        file=sys.stderr,
    )
    data = _get(url)
    digest = _sha256(data).hexdigest()
    if expected_sha256 and digest != expected_sha256.lower():
        raise SystemExit(
            f"hash mismatch for {url}: expected {expected_sha256}, got {digest}"
        )
    if keep is not None:
        keep.mkdir(parents=True, exist_ok=True)
        # ``.quarantine`` suffix so it is never mistaken for an installable wheel.
        target = keep / (url.rsplit("/", 1)[-1] + ".quarantine")
        target.write_bytes(data)
        print(f"  ! kept quarantined copy at {target}", file=sys.stderr)
    wf = WheelFile(filename=url.rsplit("/", 1)[-1], url=url, sha256=digest, size=len(data))
    return VersionRecord(version=ver, source="direct-download", files=[wf], downloaded=True)


def backfill_version(
    pkg: str,
    ver: str,
    *,
    allow_download: bool,
    url: str | None,
    keep: Path | None,
) -> VersionRecord | None:
    """Walk the ladder for one version, stopping at the first rung that yields files."""
    rec = fetch_live_pypi(pkg, ver)
    if rec:
        return rec
    rec = fetch_wayback(pkg, ver)
    if rec:
        return rec
    if allow_download and url:
        return fetch_direct(url, ver, keep=keep)
    return None


# ---------------------------------------------------------------------------
# Index writing
# ---------------------------------------------------------------------------


def write_into_index(index_path: Path, records: list[VersionRecord]) -> list[str]:
    """Patch ``files[]`` for matching versions in the snapshot index, in place.

    Only versions already present in the index are touched; key order is
    preserved (only each matched ``files`` array changes). Returns the list of
    versions actually updated.
    """
    data = json.loads(index_path.read_text(encoding="utf-8"))
    by_ver = {r.version: r for r in records if r and r.files}
    updated: list[str] = []
    for v in data.get("versions", []):
        rec = by_ver.get(v.get("version"))
        if rec:
            v["files"] = [f.to_index_entry() for f in rec.files]
            updated.append(rec.version)
    if updated:
        index_path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    return updated


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _print_record(rec: VersionRecord | None, ver: str) -> None:
    if rec is None:
        print(f"{ver}: UNRESOLVED (metadata-only). Try --allow-download --url <cdn-url>, ")
        print("         or backfill url+sha256+size from BigQuery distribution_metadata.")
        return
    tag = " [DOWNLOADED]" if rec.downloaded else ""
    print(f"{ver}: {len(rec.files)} file(s) via {rec.source}{tag}")
    entries = [f.to_index_entry() for f in rec.files]
    print(json.dumps(entries, indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Backfill snapshot files[] (url+sha256+size) for PyPI releases.",
        epilog="Default is metadata-only (no artifact download). See module docstring.",
    )
    parser.add_argument("package", help="PyPI package name, e.g. ultralytics")
    parser.add_argument("versions", nargs="+", help="one or more versions, e.g. 8.3.41 8.3.42")
    parser.add_argument(
        "--allow-download",
        action="store_true",
        help="enable rung 3 (direct CDN fetch). Off by default; bytes are hashed, not run.",
    )
    parser.add_argument(
        "--url",
        help="explicit artifact URL for --allow-download (only valid with a single version).",
    )
    parser.add_argument(
        "--keep",
        metavar="DIR",
        help="keep downloaded bytes as <DIR>/<name>.quarantine for manual review.",
    )
    parser.add_argument(
        "--write",
        metavar="SNAPSHOT_JSON",
        help="patch this snapshot index in place for any versions it contains.",
    )
    args = parser.parse_args(argv)

    if args.url and len(args.versions) != 1:
        parser.error("--url is only valid with exactly one version")
    if args.url and not args.allow_download:
        parser.error("--url requires --allow-download")

    keep = Path(args.keep) if args.keep else None
    records: list[VersionRecord] = []
    for ver in args.versions:
        print(f"== {args.package} {ver} ==", file=sys.stderr)
        rec = backfill_version(
            args.package, ver, allow_download=args.allow_download, url=args.url, keep=keep
        )
        records.append(rec) if rec else records.append(VersionRecord(ver, "unresolved", []))
        _print_record(rec, ver)

    if args.write:
        index_path = Path(args.write)
        updated = write_into_index(index_path, records)
        if updated:
            print(f"\nwrote {len(updated)} version(s) into {index_path}: {', '.join(updated)}")
        else:
            print(f"\nno matching versions to write into {index_path}")

    resolved = sum(1 for r in records if r.files)
    print(f"\n{resolved}/{len(args.versions)} version(s) resolved.", file=sys.stderr)
    return 0 if resolved else 1


if __name__ == "__main__":
    raise SystemExit(main())
