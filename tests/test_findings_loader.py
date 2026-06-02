"""Unit tests for the findings loader and validator failure modes."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agent_invest_bench import (
    Finding,
    FindingsFile,
    Meta,
    ValidationError,
    load_findings,
    validate,
)

_VALID_META = {
    "package": "examplepkg",
    "ecosystem": "pypi",
    "disclosure_date": "2026-01-15",
    "snapshot_date": "2026-01-15",
    "threat_actor": "test-actor",
}

_VALID_FINDING = {
    "id": "F1",
    "tier": "primary",
    "priority": "critical",
    "type": "package_identification",
    "claim": "examplepkg 1.2.3 is malicious",
    "minimum_evidence_required": ["1.2.3"],
    "aliases": ["v1.2.3"],
}


def _write(tmp_path: Path, data: dict) -> Path:
    p = tmp_path / "examplepkg-2026-01-15.findings.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return p


def _doc(*findings: dict) -> dict:
    return {"meta": dict(_VALID_META), "findings": [dict(f) for f in findings]}


def test_loads_minimal_valid_file(tmp_path: Path) -> None:
    p = _write(tmp_path, _doc(_VALID_FINDING))
    f = load_findings(p)
    assert isinstance(f, FindingsFile)
    assert f.meta.package == "examplepkg"
    assert len(f) == 1
    assert f.by_id("F1").claim.startswith("examplepkg")


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="file not found"):
        load_findings(tmp_path / "nope.findings.yaml")


def test_top_level_must_be_mapping(tmp_path: Path) -> None:
    p = tmp_path / "x.findings.yaml"
    p.write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="top-level YAML must be a mapping"):
        load_findings(p)


def test_missing_meta_keys(tmp_path: Path) -> None:
    doc = _doc(_VALID_FINDING)
    del doc["meta"]["threat_actor"]
    p = _write(tmp_path, doc)
    with pytest.raises(ValidationError, match="meta missing required keys"):
        load_findings(p)


def test_unknown_ecosystem(tmp_path: Path) -> None:
    doc = _doc(_VALID_FINDING)
    doc["meta"]["ecosystem"] = "cargo"
    p = _write(tmp_path, doc)
    with pytest.raises(ValidationError, match="ecosystem='cargo'"):
        load_findings(p)


def test_bad_date_format(tmp_path: Path) -> None:
    doc = _doc(_VALID_FINDING)
    doc["meta"]["disclosure_date"] = "15/01/2026"
    p = _write(tmp_path, doc)
    with pytest.raises(ValidationError, match="ISO-8601 date"):
        load_findings(p)


def test_findings_must_be_non_empty(tmp_path: Path) -> None:
    doc = _doc()
    p = _write(tmp_path, doc)
    with pytest.raises(ValidationError, match="'findings' must be a non-empty list"):
        load_findings(p)


def test_bad_finding_id(tmp_path: Path) -> None:
    bad = dict(_VALID_FINDING, id="Finding-One")
    p = _write(tmp_path, _doc(bad))
    with pytest.raises(ValidationError, match="must match"):
        load_findings(p)


def test_duplicate_finding_id(tmp_path: Path) -> None:
    p = _write(tmp_path, _doc(_VALID_FINDING, _VALID_FINDING))
    with pytest.raises(ValidationError, match="duplicate finding id 'F1'"):
        load_findings(p)


def test_unknown_tier(tmp_path: Path) -> None:
    bad = dict(_VALID_FINDING, tier="secondary")
    p = _write(tmp_path, _doc(bad))
    with pytest.raises(ValidationError, match="tier='secondary'"):
        load_findings(p)


def test_unknown_priority(tmp_path: Path) -> None:
    bad = dict(_VALID_FINDING, priority="urgent")
    p = _write(tmp_path, _doc(bad))
    with pytest.raises(ValidationError, match="priority='urgent'"):
        load_findings(p)


def test_unknown_type(tmp_path: Path) -> None:
    bad = dict(_VALID_FINDING, type="vibe")
    p = _write(tmp_path, _doc(bad))
    with pytest.raises(ValidationError, match="type='vibe'"):
        load_findings(p)


def test_empty_minimum_evidence_required(tmp_path: Path) -> None:
    bad = dict(_VALID_FINDING, minimum_evidence_required=[])
    p = _write(tmp_path, _doc(bad))
    with pytest.raises(ValidationError, match="minimum_evidence_required must be non-empty"):
        load_findings(p)


def test_context_without_requires_tools(tmp_path: Path) -> None:
    bad = dict(_VALID_FINDING, id="F2", tier="context")
    p = _write(tmp_path, _doc(_VALID_FINDING, bad))
    with pytest.raises(ValidationError, match="F2: tier=context requires"):
        load_findings(p)


def test_primary_with_requires_tools_rejected(tmp_path: Path) -> None:
    bad = dict(_VALID_FINDING, requires_tools=["github_repo_read"])
    p = _write(tmp_path, _doc(bad))
    with pytest.raises(ValidationError, match="tier=primary must not declare requires_tools"):
        load_findings(p)


def test_context_with_requires_tools_accepted(tmp_path: Path) -> None:
    ctx = dict(
        _VALID_FINDING,
        id="F2",
        tier="context",
        priority="medium",
        type="upstream_link",
        requires_tools=["github_repo_read"],
    )
    p = _write(tmp_path, _doc(_VALID_FINDING, ctx))
    f = load_findings(p)
    assert f.by_id("F2").requires_tools == ("github_repo_read",)
    assert f.by_id("F2").is_context
    assert f.by_id("F1").is_primary


def test_validate_callable_on_constructed_objects() -> None:
    """validate() also works on programmatically-built FindingsFile objects."""
    file = FindingsFile(
        meta=Meta(
            package="x",
            ecosystem="pypi",
            disclosure_date=__import__("datetime").date(2026, 1, 1),
            snapshot_date=__import__("datetime").date(2026, 1, 1),
            threat_actor="t",
        ),
        findings=(
            Finding(
                id="F1",
                tier="primary",
                priority="critical",
                type="impact",
                claim="c",
                minimum_evidence_required=("e",),
            ),
        ),
    )
    validate(file)  # should not raise


def test_helpers_primary_and_context_partition(tmp_path: Path) -> None:
    ctx = dict(
        _VALID_FINDING,
        id="F2",
        tier="context",
        priority="low",
        type="attribution",
        requires_tools=["web_search"],
    )
    p = _write(tmp_path, _doc(_VALID_FINDING, ctx))
    f = load_findings(p)
    assert [x.id for x in f.primary()] == ["F1"]
    assert [x.id for x in f.context()] == ["F2"]
