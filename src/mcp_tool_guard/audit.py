"""Tamper-evident SHA-256 hash-chained audit trail for MCP tool governance."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import canonical_json_bytes
from .models import AuditEntry


class AuditLog:
    """Append-only hash-chained audit log with cryptographic tamper verification."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []
        self._last_hash: str = ""

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def record(
        self,
        *,
        event_type: str,
        server_name: str,
        tool_name: str,
        actor: str,
        decision: str,
        reason: str,
        details: Mapping[str, Any] | None = None,
    ) -> AuditEntry:
        seq = len(self._entries) + 1
        ts = datetime.now(timezone.utc).isoformat()
        prev_hash = self._last_hash
        details_dict = dict(details or {})
        core = {
            "seq": seq,
            "timestamp": ts,
            "event_type": event_type,
            "server_name": server_name,
            "tool_name": tool_name,
            "actor": actor,
            "decision": decision,
            "reason": reason,
            "details": details_dict,
            "prev_hash": prev_hash,
        }
        entry_hash = hashlib.sha256(canonical_json_bytes(core)).hexdigest()
        entry = AuditEntry(
            seq=seq,
            timestamp=ts,
            event_type=event_type,
            server_name=server_name,
            tool_name=tool_name,
            actor=actor,
            decision=decision,
            reason=reason,
            details=details_dict,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        self._last_hash = entry_hash
        return entry

    def verify_chain(self) -> tuple[bool, int]:
        """Verify monotonic seq, prev_hash linkage, and entry_hash integrity.

        Returns ``(True, -1)`` if intact, or ``(False, first_invalid_index)``.
        """
        expected_prev = ""
        for idx, entry in enumerate(self._entries):
            if entry.seq != idx + 1 or entry.prev_hash != expected_prev:
                return False, idx
            core = {
                "seq": entry.seq,
                "timestamp": entry.timestamp,
                "event_type": entry.event_type,
                "server_name": entry.server_name,
                "tool_name": entry.tool_name,
                "actor": entry.actor,
                "decision": entry.decision,
                "reason": entry.reason,
                "details": entry.details,
                "prev_hash": entry.prev_hash,
            }
            computed = hashlib.sha256(canonical_json_bytes(core)).hexdigest()
            if computed != entry.entry_hash:
                return False, idx
            expected_prev = entry.entry_hash
        return True, -1

    def to_dicts(self) -> list[dict[str, Any]]:
        return [
            {
                "seq": e.seq,
                "timestamp": e.timestamp,
                "event_type": e.event_type,
                "server_name": e.server_name,
                "tool_name": e.tool_name,
                "actor": e.actor,
                "decision": e.decision,
                "reason": e.reason,
                "details": e.details,
                "prev_hash": e.prev_hash,
                "entry_hash": e.entry_hash,
            }
            for e in self._entries
        ]

    def to_jsonl(self) -> str:
        return "\n".join(
            json.dumps(item, sort_keys=True, ensure_ascii=False)
            for item in self.to_dicts()
        )

    def write_jsonl(self, path: str | Path) -> None:
        content = self.to_jsonl()
        Path(path).write_text(content + ("\n" if content else ""), encoding="utf-8")

    @classmethod
    def from_jsonl(cls, text: str) -> AuditLog:
        log = cls()
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            raw = json.loads(stripped)
            entry = AuditEntry(
                seq=int(raw["seq"]),
                timestamp=str(raw["timestamp"]),
                event_type=str(raw["event_type"]),
                server_name=str(raw["server_name"]),
                tool_name=str(raw["tool_name"]),
                actor=str(raw["actor"]),
                decision=str(raw["decision"]),
                reason=str(raw["reason"]),
                details=dict(raw.get("details", {})),
                prev_hash=str(raw["prev_hash"]),
                entry_hash=str(raw["entry_hash"]),
            )
            log._entries.append(entry)
            log._last_hash = entry.entry_hash
        return log
