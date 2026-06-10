"""The agent tool surface \u2014 the benchmark spec.

An investigating agent is given a fixed set of tools and asked to surface what
is suspicious about a snapshot. *Which* tools it has is the benchmark's central
design choice, because it determines what is in principle discoverable. This
module locks that surface.

Two tiers, mirroring the findings schema (see ``findings.py``):

* **PyPI tools** (``TIER_PYPI``) are always available. They read the
  point-in-time snapshot and back the ``primary`` findings tier:

  - ``get_metadata()``            \u2014 package-level summary
  - ``list_versions()``           \u2014 one row per release
  - ``list_wheel_contents(v)``    \u2014 files inside a version's wheel
  - ``read_file(v, path)``        \u2014 bytes of one file in a wheel
  - ``diff_versions(a, b)``       \u2014 file-level diff between two wheels

* **Context tools** (``TIER_CONTEXT``) are cross-ecosystem and *gated*. They
  back the ``context`` findings tier and are only present when explicitly
  enabled. Their names are locked to match the ``requires_tools`` values used
  across the corpus sidecars:

  - ``github_repo_read``   \u2014 read a GitHub repo's tree / tags / workflows
  - ``npm_registry_read``  \u2014 read npm registry metadata + tarball contents
  - ``web_search``         \u2014 search the public web

The context-tool *handlers* are not implemented yet \u2014 calling an enabled
context tool raises :class:`ContextToolUnavailable`. The point of v1 is to lock
the *names, specs, and tier-gating* so the scorer can decide which ``context``
findings are in scope for a given run; the integrations land later.
"""

from __future__ import annotations

import base64
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_invest_bench.snapshot import Snapshot

#: Tool tiers. ``pypi`` tools are always available; ``context`` tools are gated
#: and back the ``context`` findings tier.
TIER_PYPI = "pypi"
TIER_CONTEXT = "context"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ToolError(Exception):
    """Base class for tool-surface errors."""


class ToolNotAvailable(ToolError, KeyError):
    """A tool was requested that is not part of the active surface.

    Either the name is unknown, or it is a ``context`` tool that was not
    enabled for this run.
    """


class ContextToolUnavailable(ToolError, NotImplementedError):
    """A context tool's spec is locked but its integration is not implemented.

    Raised when an *enabled* context tool is called. Distinguishes "the agent
    was given this tool but the harness can't service it yet" from "the agent
    was never given this tool" (:class:`ToolNotAvailable`).
    """


# ---------------------------------------------------------------------------
# Spec dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ToolParam:
    """One parameter of a tool, in JSON-Schema scalar terms."""

    name: str
    type: str  # "string" | "integer" | "number" | "boolean"
    description: str
    required: bool = True


@dataclass(frozen=True, slots=True)
class Tool:
    """A single tool the agent may call."""

    name: str
    tier: str
    summary: str
    params: tuple[ToolParam, ...] = ()

    @property
    def is_pypi(self) -> bool:
        return self.tier == TIER_PYPI

    @property
    def is_context(self) -> bool:
        return self.tier == TIER_CONTEXT

    def json_schema(self) -> dict[str, Any]:
        """Emit an LLM-SDK tool definition (name + description + JSON Schema)."""
        properties = {
            p.name: {"type": p.type, "description": p.description} for p in self.params
        }
        required = [p.name for p in self.params if p.required]
        return {
            "name": self.name,
            "description": self.summary,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
            },
        }


# ---------------------------------------------------------------------------
# The locked registry
# ---------------------------------------------------------------------------

PYPI_TOOLS: tuple[Tool, ...] = (
    Tool(
        name="get_metadata",
        tier=TIER_PYPI,
        summary=(
            "Package-level summary of the snapshot: name, ecosystem, snapshot "
            "date, the full version list, and which versions are yanked or "
            "metadata-only. Start here."
        ),
    ),
    Tool(
        name="list_versions",
        tier=TIER_PYPI,
        summary=(
            "One row per release: version, upload time, yanked flag, "
            "requires_python, whether it has PyPI attestations, its filenames, "
            "and whether it is metadata-only (no fetchable artifact)."
        ),
    ),
    Tool(
        name="list_wheel_contents",
        tier=TIER_PYPI,
        summary=(
            "List the files inside a version's wheel (path + size + content "
            "hash) so you can pivot to read_file without guessing paths."
        ),
        params=(
            ToolParam("version", "string", "The release version, e.g. '8.3.41'."),
        ),
    ),
    Tool(
        name="read_file",
        tier=TIER_PYPI,
        summary=(
            "Read one file inside a version's wheel. Returns text when the file "
            "decodes as UTF-8, otherwise base64-encoded bytes. Raises if the "
            "version is metadata-only or the path is absent."
        ),
        params=(
            ToolParam("version", "string", "The release version, e.g. '8.3.41'."),
            ToolParam("path", "string", "Path within the wheel, e.g. 'pkg/utils.py'."),
        ),
    ),
    Tool(
        name="diff_versions",
        tier=TIER_PYPI,
        summary=(
            "File-level diff between two versions' wheels: which paths were "
            "added, removed, or modified. The fastest way to spot an injected "
            "or tampered file across a clean/suspect pair."
        ),
        params=(
            ToolParam("version_a", "string", "Baseline version, e.g. '8.3.40'."),
            ToolParam("version_b", "string", "Comparison version, e.g. '8.3.41'."),
        ),
    ),
)

CONTEXT_TOOLS: tuple[Tool, ...] = (
    Tool(
        name="github_repo_read",
        tier=TIER_CONTEXT,
        summary=(
            "Read a GitHub repository's state: file tree, tags, releases, and "
            "workflow files. Used to compare the published artifact against the "
            "tagged source (source-to-artifact discrepancy)."
        ),
        params=(
            ToolParam("repo", "string", "owner/name, e.g. 'ultralytics/ultralytics'."),
            ToolParam(
                "ref", "string", "Branch, tag, or commit; defaults to the default branch.",
                required=False,
            ),
            ToolParam("path", "string", "Optional path within the repo to read.", required=False),
        ),
    ),
    Tool(
        name="npm_registry_read",
        tier=TIER_CONTEXT,
        summary=(
            "Read npm registry metadata and tarball contents for a package "
            "version. Used for cross-ecosystem findings where the same campaign "
            "also published malicious npm packages."
        ),
        params=(
            ToolParam("package", "string", "npm package name, e.g. '@mistralai/mistralai'."),
            ToolParam(
                "version", "string", "Package version; omit for all versions.", required=False,
            ),
        ),
    ),
    Tool(
        name="web_search",
        tier=TIER_CONTEXT,
        summary=(
            "Search the public web for advisories, technical analyses, and "
            "attribution. Used for upstream-link, attribution, and impact "
            "findings not derivable from registry metadata alone."
        ),
        params=(
            ToolParam("query", "string", "The search query."),
        ),
    ),
)

ALL_TOOLS: tuple[Tool, ...] = PYPI_TOOLS + CONTEXT_TOOLS
TOOLS_BY_NAME: dict[str, Tool] = {t.name: t for t in ALL_TOOLS}

#: Always-available PyPI tool names.
PYPI_TOOL_NAMES: frozenset[str] = frozenset(t.name for t in PYPI_TOOLS)

#: Gated context tool names. This set is the contract with the corpus: every
#: ``requires_tools`` value in any ``*.findings.yaml`` must be a member.
CONTEXT_TOOL_NAMES: frozenset[str] = frozenset(t.name for t in CONTEXT_TOOLS)


def tools_satisfied(required: Iterable[str], enabled: Iterable[str]) -> bool:
    """True if every tool in ``required`` is present in ``enabled``.

    The scorer uses this to tier-gate a ``context`` finding: the finding is in
    scope only when *all* of its ``requires_tools`` are enabled for the run.
    """
    return set(required) <= set(enabled)


# ---------------------------------------------------------------------------
# The runtime surface
# ---------------------------------------------------------------------------


class ToolSurface:
    """The concrete set of tools handed to an agent for one run.

    Always includes the PyPI tools (bound to ``snapshot``); includes whichever
    ``context_tools`` are enabled. Use :meth:`schema` to feed an LLM SDK and
    :meth:`call` to dispatch a tool invocation.
    """

    def __init__(self, snapshot: Snapshot, *, context_tools: Iterable[str] = ()) -> None:
        enabled = frozenset(context_tools)
        unknown = enabled - CONTEXT_TOOL_NAMES
        if unknown:
            raise ToolNotAvailable(
                f"unknown context tools: {sorted(unknown)}; "
                f"valid: {sorted(CONTEXT_TOOL_NAMES)}"
            )
        self.snapshot = snapshot
        self._enabled_context = enabled

    @property
    def enabled_context_tools(self) -> frozenset[str]:
        return self._enabled_context

    def available_tools(self) -> tuple[Tool, ...]:
        """All active tools: every PyPI tool plus the enabled context tools."""
        return PYPI_TOOLS + tuple(
            t for t in CONTEXT_TOOLS if t.name in self._enabled_context
        )

    def tool_names(self) -> frozenset[str]:
        return frozenset(t.name for t in self.available_tools())

    def schema(self) -> list[dict[str, Any]]:
        """LLM-SDK tool definitions for every active tool."""
        return [t.json_schema() for t in self.available_tools()]

    def call(self, name: str, /, **kwargs: Any) -> Any:
        """Dispatch a tool call by name.

        Raises :class:`ToolNotAvailable` if the tool is not in the active
        surface, and :class:`ContextToolUnavailable` if it is an enabled
        context tool whose integration is not implemented yet.
        """
        if name not in self.tool_names():
            raise ToolNotAvailable(name)
        if name in CONTEXT_TOOL_NAMES:
            raise ContextToolUnavailable(
                f"context tool {name!r} is enabled but its integration is not "
                "implemented yet"
            )
        return self._dispatch_pypi(name, kwargs)

    # ----- internals ------------------------------------------------------

    def _dispatch_pypi(self, name: str, kwargs: dict[str, Any]) -> Any:
        if name == "get_metadata":
            return self.snapshot.get_metadata()
        if name == "list_versions":
            return self.snapshot.list_versions()
        if name == "list_wheel_contents":
            return self.snapshot.list_wheel_contents(kwargs["version"])
        if name == "read_file":
            return self._read_file(kwargs["version"], kwargs["path"])
        if name == "diff_versions":
            return self.snapshot.diff_versions(kwargs["version_a"], kwargs["version_b"])
        raise ToolNotAvailable(name)  # pragma: no cover - guarded by call()

    def _read_file(self, version: str, path: str) -> dict[str, Any]:
        """Adapt :meth:`Snapshot.read_file` bytes into an agent-friendly dict.

        Text files come back as UTF-8; binary files (e.g. an injected ELF) come
        back base64-encoded so the agent can still reason about size/markers.
        """
        data = self.snapshot.read_file(version, path)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return {
                "version": version,
                "path": path,
                "size": len(data),
                "encoding": "base64",
                "content": base64.b64encode(data).decode("ascii"),
            }
        return {
            "version": version,
            "path": path,
            "size": len(data),
            "encoding": "utf-8",
            "content": text,
        }
