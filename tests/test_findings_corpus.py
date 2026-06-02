"""Golden tests: every sidecar in ``docs/attacks/`` must parse + validate.

This is the contract the rest of Phase 2 leans on. If any of these break,
something has drifted between the markdown writeups and the YAML, or the
schema has been changed without updating the loader.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_invest_bench import (
    FindingsFile,
    load_findings,
    load_findings_dir,
)

EXPECTED_CORPUS_SIZE = 5

EXPECTED_PACKAGES = {
    "litellm",
    "lightning",
    "mistralai",
    "ultralytics",
    "torchtriton",
}


def test_corpus_size_is_five(findings_files: list[Path]) -> None:
    assert len(findings_files) == EXPECTED_CORPUS_SIZE, (
        f"expected {EXPECTED_CORPUS_SIZE} sidecars, found {len(findings_files)}: "
        f"{[p.name for p in findings_files]}"
    )


def test_load_findings_dir(attacks_dir: Path) -> None:
    files = load_findings_dir(attacks_dir)
    assert len(files) == EXPECTED_CORPUS_SIZE
    packages = {f.meta.package for f in files}
    assert packages == EXPECTED_PACKAGES


@pytest.fixture(params=[p for p in sorted(Path(__file__).resolve().parent.parent.glob("docs/attacks/*.findings.yaml"))], ids=lambda p: p.stem)
def corpus_file(request: pytest.FixtureRequest) -> FindingsFile:
    """One :class:`FindingsFile` per sidecar in the corpus."""
    return load_findings(request.param)


def test_findings_loads_cleanly(corpus_file: FindingsFile) -> None:
    assert corpus_file.meta.package
    assert corpus_file.meta.ecosystem in {"pypi", "npm"}
    assert len(corpus_file) >= 1


def test_finding_ids_are_unique_and_sequential(corpus_file: FindingsFile) -> None:
    ids = [f.id for f in corpus_file]
    assert ids == sorted(ids, key=lambda x: int(x[1:])), (
        f"finding ids not in F1..Fn order for {corpus_file.meta.package}: {ids}"
    )
    assert len(set(ids)) == len(ids), f"duplicate finding ids: {ids}"


def test_at_least_one_primary_finding(corpus_file: FindingsFile) -> None:
    primary = corpus_file.primary()
    assert primary, (
        f"{corpus_file.meta.package} has no primary findings; the snapshot-only "
        "agent would score zero against it"
    )


def test_context_findings_have_requires_tools(corpus_file: FindingsFile) -> None:
    for f in corpus_file.context():
        assert f.requires_tools, (
            f"{corpus_file.meta.package}:{f.id} is tier=context but declares no requires_tools"
        )


def test_primary_findings_have_no_requires_tools(corpus_file: FindingsFile) -> None:
    for f in corpus_file.primary():
        assert not f.requires_tools, (
            f"{corpus_file.meta.package}:{f.id} is tier=primary but declares "
            f"requires_tools={list(f.requires_tools)!r}"
        )


def test_minimum_evidence_required_non_empty(corpus_file: FindingsFile) -> None:
    for f in corpus_file:
        assert f.minimum_evidence_required, (
            f"{corpus_file.meta.package}:{f.id} has empty minimum_evidence_required"
        )


def test_snapshot_date_not_after_disclosure_plus_buffer(corpus_file: FindingsFile) -> None:
    # Snapshots should be at or very close to disclosure — typically the same day
    # or within a few days (e.g. ultralytics snapshots 2024-12-07 to cover all 4
    # malicious versions disclosed across 12-04..12-07).
    delta = (corpus_file.meta.snapshot_date - corpus_file.meta.disclosure_date).days
    assert -1 <= delta <= 14, (
        f"{corpus_file.meta.package}: snapshot_date={corpus_file.meta.snapshot_date} is "
        f"{delta} days from disclosure_date={corpus_file.meta.disclosure_date} "
        "(expected within [-1, +14])"
    )
