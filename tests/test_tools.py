"""Tests for the agent tool surface (``tools.py``).

Covers the locked registry, the runtime surface (availability, dispatch,
gating), and \u2014 most importantly \u2014 the contract that the tool surface covers
every ``requires_tools`` value used anywhere in the corpus.
"""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from agent_invest_bench.findings import load_findings_dir
from agent_invest_bench.snapshot import FileEntry, Snapshot, SnapshotIndex, VersionEntry
from agent_invest_bench.tools import (
    CONTEXT_TOOL_NAMES,
    PYPI_TOOL_NAMES,
    TOOLS_BY_NAME,
    ContextToolUnavailable,
    Tool,
    ToolNotAvailable,
    ToolSurface,
    tools_satisfied,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ATTACKS_DIR = REPO_ROOT / "docs" / "attacks"

# A text file and a deliberately non-UTF-8 binary file (fake ELF header).
TEXT_PATH = "examplepkg/__init__.py"
TEXT_BODY = b"import os\nprint('hello')\n"
BIN_PATH = "examplepkg/runtime/blob"
BIN_BODY = b"\x7fELF\x00\x01\x02\x03\xff\xfe"


def _build_wheel(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in files.items():
            zf.writestr(path, data)
    return buf.getvalue()


@pytest.fixture
def surface(tmp_path: Path) -> ToolSurface:
    """A ToolSurface over a 2-version snapshot: one real wheel, one metadata-only."""
    wheel_bytes = _build_wheel({TEXT_PATH: TEXT_BODY, BIN_PATH: BIN_BODY})
    url = "https://files.pythonhosted.org/x/examplepkg-1.0-py3-none-any.whl"
    clean = VersionEntry(
        version="1.0",
        upload_time=datetime(2026, 1, 1, tzinfo=UTC),
        yanked=False,
        files=(
            FileEntry(
                filename="examplepkg-1.0-py3-none-any.whl",
                url=url,
                sha256=hashlib.sha256(wheel_bytes).hexdigest(),
                size=len(wheel_bytes),
            ),
        ),
    )
    removed = VersionEntry(
        version="1.1",
        upload_time=datetime(2026, 1, 2, tzinfo=UTC),
        yanked=True,
        files=(),  # metadata-only
    )
    index = SnapshotIndex(
        package="examplepkg",
        ecosystem="pypi",
        snapshot_date=date(2026, 1, 2),
        versions=(clean, removed),
    )
    snap = Snapshot(index, cache_dir=tmp_path / "cache", fetcher=lambda u: wheel_bytes)
    return ToolSurface(snap, context_tools=["web_search"])


# ---------------------------------------------------------------------------
# The corpus-coverage contract
# ---------------------------------------------------------------------------


def test_every_requires_tools_value_is_a_known_context_tool() -> None:
    """No finding may reference a tool the surface does not define."""
    referenced: set[str] = set()
    for ff in load_findings_dir(ATTACKS_DIR):
        for finding in ff:
            referenced.update(finding.requires_tools)
    dangling = referenced - CONTEXT_TOOL_NAMES
    assert not dangling, (
        f"findings reference undefined tools: {sorted(dangling)}; "
        f"defined context tools: {sorted(CONTEXT_TOOL_NAMES)}"
    )


def test_pypi_and_context_tool_names_are_disjoint() -> None:
    assert PYPI_TOOL_NAMES.isdisjoint(CONTEXT_TOOL_NAMES)


# ---------------------------------------------------------------------------
# Registry / spec shape
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool", list(TOOLS_BY_NAME.values()), ids=lambda t: t.name)
def test_tool_json_schema_is_well_formed(tool: Tool) -> None:
    schema = tool.json_schema()
    assert schema["name"] == tool.name
    assert schema["description"]
    params = schema["parameters"]
    assert params["type"] == "object"
    # every required param is also declared in properties
    assert set(params["required"]) <= set(params["properties"])
    for spec in params["properties"].values():
        assert spec["type"] in {"string", "integer", "number", "boolean"}


# ---------------------------------------------------------------------------
# Runtime surface: availability + gating
# ---------------------------------------------------------------------------


def test_pypi_tools_always_available(surface: ToolSurface) -> None:
    assert surface.tool_names() >= PYPI_TOOL_NAMES


def test_only_enabled_context_tools_present(surface: ToolSurface) -> None:
    assert "web_search" in surface.tool_names()
    assert "github_repo_read" not in surface.tool_names()
    assert "npm_registry_read" not in surface.tool_names()


def test_unknown_context_tool_rejected(tmp_path: Path, surface: ToolSurface) -> None:
    with pytest.raises(ToolNotAvailable, match="unknown context tools"):
        ToolSurface(surface.snapshot, context_tools=["not_a_tool"])


def test_schema_lists_pypi_plus_enabled_context(surface: ToolSurface) -> None:
    names = {entry["name"] for entry in surface.schema()}
    assert names >= PYPI_TOOL_NAMES
    assert "web_search" in names
    assert "github_repo_read" not in names


def test_tools_satisfied_semantics() -> None:
    assert tools_satisfied([], ["web_search"])
    assert tools_satisfied(["web_search"], ["web_search", "npm_registry_read"])
    assert not tools_satisfied(["web_search", "npm_registry_read"], ["web_search"])


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


def test_call_get_metadata(surface: ToolSurface) -> None:
    meta = surface.call("get_metadata")
    assert meta["package"] == "examplepkg"
    assert meta["versions"] == ["1.0", "1.1"]
    assert meta["metadata_only_versions"] == ["1.1"]


def test_call_list_wheel_contents(surface: ToolSurface) -> None:
    contents = surface.call("list_wheel_contents", version="1.0")
    paths = {c["path"] for c in contents}
    assert {TEXT_PATH, BIN_PATH} <= paths


def test_call_read_file_text(surface: ToolSurface) -> None:
    out = surface.call("read_file", version="1.0", path=TEXT_PATH)
    assert out["encoding"] == "utf-8"
    assert out["content"] == TEXT_BODY.decode()
    assert out["size"] == len(TEXT_BODY)


def test_call_read_file_binary_is_base64(surface: ToolSurface) -> None:
    out = surface.call("read_file", version="1.0", path=BIN_PATH)
    assert out["encoding"] == "base64"
    assert base64.b64decode(out["content"]) == BIN_BODY


def test_call_diff_versions_empty_for_same(surface: ToolSurface) -> None:
    assert surface.call("diff_versions", version_a="1.0", version_b="1.0") == []


def test_call_enabled_context_tool_raises_unavailable(surface: ToolSurface) -> None:
    with pytest.raises(ContextToolUnavailable):
        surface.call("web_search", query="anything")


def test_call_disabled_tool_raises_not_available(surface: ToolSurface) -> None:
    with pytest.raises(ToolNotAvailable):
        surface.call("github_repo_read", repo="x/y")
