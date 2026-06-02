"""Loader and validator for ``<package>-<date>.findings.yaml`` sidecar files.

The schema is locked against the v1 corpus of five attacks. See
``docs/attacks/_template.md`` for the authoritative human-readable description
and ``docs/attacks/*.findings.yaml`` for live examples.

A findings file has two top-level keys:

* ``meta`` — package identification + snapshot pinning.
* ``findings`` — ordered list of scoring items (``F1``, ``F2``, ...).

Findings are tiered:

* ``primary`` findings are derivable from the PyPI snapshot alone and are
  scored on every run.
* ``context`` findings need cross-ecosystem tools (npm, GitHub, web search)
  and are only scored when the agent has been given the matching
  ``requires_tools``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import yaml

# ---------------------------------------------------------------------------
# Enums (kept as frozensets so the loader stays dependency-light)
# ---------------------------------------------------------------------------

#: Supported package ecosystems. v1 is PyPI-only; npm is reserved for the
#: cross-ecosystem variant of the harness.
ECOSYSTEMS: frozenset[str] = frozenset({"pypi", "npm"})

#: Finding tier. ``primary`` is scored by default; ``context`` is gated on
#: ``requires_tools`` being present in the agent's tool surface.
TIERS: frozenset[str] = frozenset({"primary", "context"})

#: Finding priority, in descending importance.
PRIORITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low"})

#: Finding semantic type. Mirrored from ``_template.md``.
TYPES: frozenset[str] = frozenset(
    {
        "package_identification",
        "mechanism",
        "file_artifact",
        "network_artifact",
        "provenance",
        "impact",
        "attribution",
        "timing",
        "upstream_link",
    }
)

#: Finding IDs follow the convention ``F<n>`` (F1, F2, ...).
_FINDING_ID_RE = re.compile(r"^F\d+$")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ValidationError(ValueError):
    """Raised when a findings file violates the locked schema.

    The ``path`` attribute, when set, points at the offending file so test
    output is easy to triage.
    """

    def __init__(self, message: str, *, path: Path | None = None) -> None:
        prefix = f"{path}: " if path is not None else ""
        super().__init__(f"{prefix}{message}")
        self.path = path


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Meta:
    """Top-level package + snapshot metadata."""

    package: str
    ecosystem: str
    disclosure_date: date
    snapshot_date: date
    threat_actor: str
    campaign: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    """One scorable claim about an attack."""

    id: str
    tier: str
    priority: str
    type: str
    claim: str
    minimum_evidence_required: tuple[str, ...]
    aliases: tuple[str, ...] = ()
    requires_tools: tuple[str, ...] = ()

    @property
    def is_primary(self) -> bool:
        return self.tier == "primary"

    @property
    def is_context(self) -> bool:
        return self.tier == "context"


@dataclass(frozen=True, slots=True)
class FindingsFile:
    """A parsed-and-validated findings sidecar."""

    meta: Meta
    findings: tuple[Finding, ...]
    path: Path | None = field(default=None, compare=False)

    def __iter__(self) -> Iterator[Finding]:
        return iter(self.findings)

    def __len__(self) -> int:
        return len(self.findings)

    def by_id(self, finding_id: str) -> Finding:
        for f in self.findings:
            if f.id == finding_id:
                return f
        raise KeyError(finding_id)

    def primary(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.is_primary)

    def context(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.is_context)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def load_findings(path: str | Path) -> FindingsFile:
    """Load and validate a single ``*.findings.yaml`` file.

    Raises :class:`ValidationError` if the file does not conform to the
    locked schema.
    """
    p = Path(path)
    try:
        with p.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except FileNotFoundError as exc:
        raise ValidationError(f"file not found: {p}", path=p) from exc
    except yaml.YAMLError as exc:
        raise ValidationError(f"YAML parse error: {exc}", path=p) from exc

    if not isinstance(raw, dict):
        raise ValidationError("top-level YAML must be a mapping", path=p)

    file = _build_findings_file(raw, path=p)
    validate(file)
    return file


def load_findings_dir(directory: str | Path) -> list[FindingsFile]:
    """Load every ``*.findings.yaml`` under ``directory`` (non-recursive)."""
    d = Path(directory)
    if not d.is_dir():
        raise ValidationError(f"not a directory: {d}", path=d)
    out: list[FindingsFile] = []
    for p in sorted(d.glob("*.findings.yaml")):
        out.append(load_findings(p))
    return out


def validate(file: FindingsFile) -> None:
    """Re-check invariants on an already-constructed :class:`FindingsFile`.

    Called by :func:`load_findings` after construction; exposed publicly so
    programmatically-built findings can be validated too.
    """
    _validate_meta(file.meta, path=file.path)
    _validate_findings(file.findings, path=file.path)


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _build_findings_file(raw: dict[str, Any], *, path: Path) -> FindingsFile:
    _require_keys(raw, {"meta", "findings"}, label="top-level", path=path)
    meta = _build_meta(raw["meta"], path=path)
    findings_raw = raw["findings"]
    if not isinstance(findings_raw, list) or not findings_raw:
        raise ValidationError("'findings' must be a non-empty list", path=path)
    findings = tuple(_build_finding(f, idx=i, path=path) for i, f in enumerate(findings_raw))
    return FindingsFile(meta=meta, findings=findings, path=path)


def _build_meta(raw: Any, *, path: Path) -> Meta:
    if not isinstance(raw, dict):
        raise ValidationError("'meta' must be a mapping", path=path)
    required = {"package", "ecosystem", "disclosure_date", "snapshot_date", "threat_actor"}
    _require_keys(raw, required, label="meta", path=path)
    return Meta(
        package=_require_str(raw["package"], "meta.package", path=path),
        ecosystem=_require_str(raw["ecosystem"], "meta.ecosystem", path=path),
        disclosure_date=_require_date(raw["disclosure_date"], "meta.disclosure_date", path=path),
        snapshot_date=_require_date(raw["snapshot_date"], "meta.snapshot_date", path=path),
        threat_actor=_require_str(raw["threat_actor"], "meta.threat_actor", path=path),
        campaign=_optional_str(raw.get("campaign"), "meta.campaign", path=path),
    )


def _build_finding(raw: Any, *, idx: int, path: Path) -> Finding:
    if not isinstance(raw, dict):
        raise ValidationError(f"findings[{idx}] must be a mapping", path=path)
    required = {"id", "tier", "priority", "type", "claim", "minimum_evidence_required"}
    _require_keys(raw, required, label=f"findings[{idx}]", path=path)
    fid = _require_str(raw["id"], f"findings[{idx}].id", path=path)
    return Finding(
        id=fid,
        tier=_require_str(raw["tier"], f"findings[{idx}].tier", path=path),
        priority=_require_str(raw["priority"], f"findings[{idx}].priority", path=path),
        type=_require_str(raw["type"], f"findings[{idx}].type", path=path),
        claim=_require_str(raw["claim"], f"findings[{idx}].claim", path=path),
        minimum_evidence_required=_require_str_list(
            raw["minimum_evidence_required"],
            f"findings[{idx}].minimum_evidence_required",
            allow_empty=False,
            path=path,
        ),
        aliases=_require_str_list(
            raw.get("aliases", []),
            f"findings[{idx}].aliases",
            allow_empty=True,
            path=path,
        ),
        requires_tools=_require_str_list(
            raw.get("requires_tools", []),
            f"findings[{idx}].requires_tools",
            allow_empty=True,
            path=path,
        ),
    )


def _validate_meta(meta: Meta, *, path: Path | None) -> None:
    if meta.ecosystem not in ECOSYSTEMS:
        raise ValidationError(
            f"meta.ecosystem={meta.ecosystem!r} not in {sorted(ECOSYSTEMS)}", path=path
        )
    if meta.snapshot_date < meta.disclosure_date and (
        meta.disclosure_date - meta.snapshot_date
    ).days > 365 * 5:
        # Sanity guard: snapshot more than 5 years before disclosure is almost
        # certainly a typo, not an intentional retro-snapshot.
        raise ValidationError(
            f"meta.snapshot_date {meta.snapshot_date} is implausibly far before "
            f"disclosure_date {meta.disclosure_date}",
            path=path,
        )


def _validate_findings(findings: Iterable[Finding], *, path: Path | None) -> None:
    seen_ids: set[str] = set()
    for f in findings:
        if not _FINDING_ID_RE.match(f.id):
            raise ValidationError(
                f"finding id {f.id!r} must match {_FINDING_ID_RE.pattern!r}", path=path
            )
        if f.id in seen_ids:
            raise ValidationError(f"duplicate finding id {f.id!r}", path=path)
        seen_ids.add(f.id)
        if f.tier not in TIERS:
            raise ValidationError(
                f"{f.id}: tier={f.tier!r} not in {sorted(TIERS)}", path=path
            )
        if f.priority not in PRIORITIES:
            raise ValidationError(
                f"{f.id}: priority={f.priority!r} not in {sorted(PRIORITIES)}", path=path
            )
        if f.type not in TYPES:
            raise ValidationError(
                f"{f.id}: type={f.type!r} not in {sorted(TYPES)}", path=path
            )
        if not f.minimum_evidence_required:
            raise ValidationError(
                f"{f.id}: minimum_evidence_required must be non-empty", path=path
            )
        if f.is_context and not f.requires_tools:
            raise ValidationError(
                f"{f.id}: tier=context requires a non-empty requires_tools list",
                path=path,
            )
        if f.is_primary and f.requires_tools:
            raise ValidationError(
                f"{f.id}: tier=primary must not declare requires_tools "
                f"(got {list(f.requires_tools)!r})",
                path=path,
            )


# ----- small typed helpers -------------------------------------------------


def _require_keys(d: dict[str, Any], keys: set[str], *, label: str, path: Path) -> None:
    missing = keys - d.keys()
    if missing:
        raise ValidationError(
            f"{label} missing required keys: {sorted(missing)}", path=path
        )


def _require_str(value: Any, field_name: str, *, path: Path) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field_name} must be a non-empty string", path=path)
    return value


def _optional_str(value: Any, field_name: str, *, path: Path) -> str | None:
    if value is None:
        return None
    return _require_str(value, field_name, path=path)


def _require_date(value: Any, field_name: str, *, path: Path) -> date:
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value)
        except ValueError as exc:
            raise ValidationError(
                f"{field_name}={value!r} is not an ISO-8601 date (YYYY-MM-DD)",
                path=path,
            ) from exc
    raise ValidationError(f"{field_name} must be a date or ISO-8601 string", path=path)


def _require_str_list(
    value: Any, field_name: str, *, allow_empty: bool, path: Path
) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValidationError(f"{field_name} must be a list", path=path)
    if not allow_empty and not value:
        raise ValidationError(f"{field_name} must be non-empty", path=path)
    out: list[str] = []
    for i, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise ValidationError(
                f"{field_name}[{i}] must be a non-empty string", path=path
            )
        out.append(item)
    return tuple(out)
