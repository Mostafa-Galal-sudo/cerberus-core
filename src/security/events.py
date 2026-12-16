"""E5 observed security events and their paired PolicyGate verdicts.

The broker/endpoint/PSK makes the transport decision. Any rejection that needs
a response is then routed through ``PolicyGate`` as ``defense/log_alert`` so the
response path stays single and auditable. No privileged action is executed
outside the gate.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from src.policy import PolicyGate
from src.storage.db import utc_now, write_lock

DENIAL_OUTCOMES = frozenset({"denied", "rate_limited", "rejected"})


def record_security_event(
    conn: sqlite3.Connection,
    gate: PolicyGate,
    *,
    control: str,
    actor: str,
    subject: str,
    outcome: str,
    reason: str,
    evidence: dict[str, Any] | None = None,
    response_target: str | None = None,
) -> dict[str, Any]:
    """Persist one observed control outcome and, for denials, the gate verdict."""
    policy_verdict: str | None = None
    policy_reason: str | None = None
    if outcome in DENIAL_OUTCOMES and response_target:
        decision = gate.authorize(
            "defense",
            "log_alert",
            response_target,
            context={
                "control": control,
                "subject": subject,
                "outcome": outcome,
                "reason": reason[:240],
            },
        )
        policy_verdict = "ALLOW" if decision.allowed else "DENY"
        policy_reason = decision.reason

    row = {
        "ts_utc": utc_now(),
        "control": control,
        "actor": actor,
        "subject": subject,
        "outcome": outcome,
        "reason": reason[:400],
        "policy_verdict": policy_verdict,
        "policy_reason": policy_reason,
        "evidence_json": json.dumps(evidence or {}, sort_keys=True, default=str),
    }
    with write_lock():
        cur = conn.execute(
            "INSERT INTO security_events "
            "(ts_utc, control, actor, subject, outcome, reason, policy_verdict, "
            "policy_reason, evidence_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row["ts_utc"], row["control"], row["actor"], row["subject"],
                row["outcome"], row["reason"], row["policy_verdict"],
                row["policy_reason"], row["evidence_json"],
            ),
        )
        conn.commit()
        row["id"] = cur.lastrowid
    return row


def list_security_events(
    conn: sqlite3.Connection,
    *,
    control: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    sql = "SELECT * FROM security_events"
    params: list[Any] = []
    if control:
        sql += " WHERE control = ?"
        params.append(control)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    return [dict(row) for row in conn.execute(sql, params)]


def security_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT control, outcome, COUNT(*) AS n FROM security_events "
        "GROUP BY control, outcome"
    ).fetchall()
    by_control: dict[str, dict[str, int]] = {}
    for row in rows:
        by_control.setdefault(row["control"], {})[row["outcome"]] = int(row["n"])
    total = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
    unpaired = conn.execute(
        "SELECT COUNT(*) FROM security_events "
        "WHERE outcome IN ('denied', 'rate_limited', 'rejected') "
        "AND policy_verdict IS NULL"
    ).fetchone()[0]
    return {
        "total": int(total),
        "by_control": by_control,
        "unpaired_denials": int(unpaired),
    }
