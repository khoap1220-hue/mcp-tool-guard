"""Canonical serialization, SHA-256 pinning, and structured diffing for MCP tools."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from .models import KNOWN_MCP_TOOL_KEYS, MCPToolDefinition

_ASCII_WS_RE = re.compile(r"[ \t\r\n]+")

# Schema/annotation keys containing human-facing prose where ASCII whitespace
# normalization prevents benign line-wrap churn without masking invisible Unicode.
_PROSE_KEYS: frozenset[str] = frozenset({"description", "title", "$comment"})


def normalize_prose_whitespace(text: str) -> str:
    """Collapse ASCII spaces, tabs, and newlines while preserving Unicode invisibles.

    Only ASCII whitespace (space, tab, CR, LF) is folded so formatting changes
    like line wraps do not invalidate pins, while zero-width characters, BiDi
    overrides, and Unicode Tag smuggling remain intact and change the pin hash.
    """
    return _ASCII_WS_RE.sub(" ", text).strip()


def _canonicalize_mapping(
    mapping: Mapping[str, Any],
    *,
    normalize_prose_keys: bool,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for raw_key in sorted(mapping.keys(), key=str):
        key = str(raw_key)
        val = mapping[raw_key]
        if normalize_prose_keys and key in _PROSE_KEYS and isinstance(val, str):
            out[key] = normalize_prose_whitespace(val)
        else:
            out[key] = _canonicalize_value(val, normalize_prose_keys=normalize_prose_keys)
    return out


def _canonicalize_value(value: Any, *, normalize_prose_keys: bool) -> Any:
    if isinstance(value, Mapping):
        return _canonicalize_mapping(value, normalize_prose_keys=normalize_prose_keys)
    if isinstance(value, list):
        return [
            _canonicalize_value(item, normalize_prose_keys=normalize_prose_keys)
            for item in value
        ]
    if isinstance(value, tuple):
        return [
            _canonicalize_value(item, normalize_prose_keys=normalize_prose_keys)
            for item in value
        ]
    return value


def canonical_tool_payload(tool: MCPToolDefinition) -> dict[str, Any]:
    """Build deterministic canonical payload covering every visible/policy field.

    Includes standard MCP fields (``name``, ``title``, ``description``,
    ``inputSchema``, ``outputSchema``, ``annotations``) and preserves every
    unknown/custom extension key in ``tool.extra_fields``.
    """
    payload: dict[str, Any] = {
        "name": tool.name,
        "title": normalize_prose_whitespace(tool.title),
        "description": normalize_prose_whitespace(tool.description),
        "inputSchema": _canonicalize_mapping(tool.input_schema, normalize_prose_keys=True),
        "outputSchema": _canonicalize_mapping(tool.output_schema, normalize_prose_keys=True),
        "annotations": _canonicalize_mapping(tool.annotations, normalize_prose_keys=True),
    }
    for key in sorted(tool.extra_fields.keys()):
        if key not in KNOWN_MCP_TOOL_KEYS:
            payload[key] = _canonicalize_value(
                tool.extra_fields[key],
                normalize_prose_keys=False,
            )
    return payload


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON bytes invariant to dictionary insertion order."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_tool_pin_hash(tool: MCPToolDefinition) -> str:
    """Compute SHA-256 hex digest over the canonical MCP tool definition."""
    return hashlib.sha256(canonical_json_bytes(canonical_tool_payload(tool))).hexdigest()


def _diff_recursive(
    old_val: Any,
    new_val: Any,
    prefix: str,
    changed: list[str],
    diffs: dict[str, dict[str, Any]],
) -> None:
    if old_val == new_val:
        return
    if isinstance(old_val, Mapping) and isinstance(new_val, Mapping):
        all_keys = sorted(set(old_val.keys()) | set(new_val.keys()), key=str)
        for key in all_keys:
            child_path = f"{prefix}.{key}" if prefix else str(key)
            has_old = key in old_val
            has_new = key in new_val
            if has_old and has_new:
                _diff_recursive(old_val[key], new_val[key], child_path, changed, diffs)
            elif has_old:
                changed.append(child_path)
                diffs[child_path] = {"before": old_val[key], "after": None, "removed": True}
            else:
                changed.append(child_path)
                diffs[child_path] = {"before": None, "after": new_val[key], "added": True}
        return

    changed.append(prefix)
    diffs[prefix] = {"before": old_val, "after": new_val}


def diff_canonical_snapshots(
    old_snap: Mapping[str, Any],
    new_snap: Mapping[str, Any],
) -> tuple[tuple[str, ...], dict[str, dict[str, Any]]]:
    """Compute sorted changed dotted field paths and before/after diff map."""
    changed: list[str] = []
    diffs: dict[str, dict[str, Any]] = {}
    _diff_recursive(old_snap, new_snap, "", changed, diffs)
    return tuple(changed), diffs
