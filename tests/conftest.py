"""Shared test fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
ATTACKS_DIR = REPO_ROOT / "docs" / "attacks"


@pytest.fixture(scope="session")
def attacks_dir() -> Path:
    """Absolute path to ``docs/attacks/``."""
    assert ATTACKS_DIR.is_dir(), f"missing attacks dir: {ATTACKS_DIR}"
    return ATTACKS_DIR


@pytest.fixture(scope="session")
def findings_files(attacks_dir: Path) -> list[Path]:
    """Every ``*.findings.yaml`` sidecar in the corpus, sorted."""
    files = sorted(attacks_dir.glob("*.findings.yaml"))
    assert files, f"no findings files under {attacks_dir}"
    return files
