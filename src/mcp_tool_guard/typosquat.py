"""MCP server-name typosquatting and confusable spoof detection."""

from __future__ import annotations

import re
from collections.abc import Sequence

from .models import TyposquatFinding
from .scanner import damerau_levenshtein, normalize_confusables

_SEPARATOR_RE = re.compile(r"[-_.]+")


def server_skeleton(name: str) -> str:
    """Fold confusables and remove visual separators (``-``, ``_``, ``.``)."""
    folded = normalize_confusables(name).strip()
    return _SEPARATOR_RE.sub("", folded)


def check_server_typosquat(
    incoming_server: str,
    trusted_servers: Sequence[str],
) -> TyposquatFinding:
    """Flag server names that spoof or sit within edit distance 1 of a trusted server."""
    clean_incoming = incoming_server.strip()
    trusted_set = {s.strip() for s in trusted_servers if s.strip()}

    if clean_incoming in trusted_set:
        return TyposquatFinding(flagged=False, incoming_server=clean_incoming)

    incoming_folded = normalize_confusables(clean_incoming)
    incoming_skel = server_skeleton(clean_incoming)

    for trusted in sorted(trusted_set):
        trusted_folded = normalize_confusables(trusted)
        trusted_skel = server_skeleton(trusted)

        # Case 1: Identical after confusable / invisible / case / separator folding
        if incoming_folded == trusted_folded or (
            incoming_skel and incoming_skel == trusted_skel
        ):
            return TyposquatFinding(
                flagged=True,
                incoming_server=clean_incoming,
                matched_trusted_server=trusted,
                reason="CONFUSABLE_SPOOF",
                edit_distance=0,
            )

        # Case 2: Damerau-Levenshtein distance == 1 (1 sub/ins/del or adjacent swap)
        dist = damerau_levenshtein(incoming_folded, trusted_folded)
        if dist == 1:
            return TyposquatFinding(
                flagged=True,
                incoming_server=clean_incoming,
                matched_trusted_server=trusted,
                reason="TYPOSQUAT_EDIT_DISTANCE_1",
                edit_distance=dist,
            )

    return TyposquatFinding(flagged=False, incoming_server=clean_incoming)
