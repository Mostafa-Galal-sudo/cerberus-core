"""E7 adversarial adaptation: deterministic scenario rotation after isolation.

The red side does not invent new targets. When the defense isolates the current
victim, the attacker keeps the same target, the same correlation chain and the
same rate-limit bucket, and switches to the next technique in a fixed order.
Every switch is authorised through ``PolicyGate`` (actor ``attack``) and written
to ``adaptation_events``; the worker reopens a new incident on the same chain
when the chain's adaptation count increases.

This module is deterministic by design so the adaptation evidence is
reproducible without any model or network dependency.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from src.policy import PolicyGate
from src.storage.db import utc_now, write_lock

ADAPTATION_ORDER: tuple[str, ...] = ("flood", "bloat", "rogue")
ACTION_FOR_SCENARIO = {
    "flood": "attack_flood",
    "bloat": "attack_bloat",
    "rogue": "attack_rogue",
}


def next_scenario(current: str) -> str:
    """Return the next technique in the fixed rotation order."""
    if current not in ADAPTATION_ORDER:
        return ADAPTATION_ORDER[0]
    return ADAPTATION_ORDER[(ADAPTATION_ORDER.index(current) + 1) % len(ADAPTATION_ORDER)]


def latest_adaptation_seq(conn: sqlite3.Connection, correlation_id: str) -> int:
    """Number of recorded adaptation switches on a correlation chain."""
    row = conn.execute(
        "SELECT COUNT(*) FROM adaptation_events WHERE correlation_id = ?",
        (correlation_id,),
    ).fetchone()
    return int(row[0] or 0)


def list_adaptations(
    conn: sqlite3.Connection,
    *,
    correlation_id: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    sql = "SELECT * FROM adaptation_events"
    params: list[Any] = []
    if correlation_id:
        sql += " WHERE correlation_id = ?"
        params.append(correlation_id)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    return [dict(row) for row in conn.execute(sql, params)]


def adaptation_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT new_scenario, outcome, COUNT(*) AS n FROM adaptation_events "
        "GROUP BY new_scenario, outcome"
    ).fetchall()
    by_scenario: dict[str, dict[str, int]] = {}
    for row in rows:
        by_scenario.setdefault(row["new_scenario"], {})[row["outcome"]] = int(row["n"])
    chains = conn.execute(
        "SELECT COUNT(DISTINCT correlation_id) FROM adaptation_events"
    ).fetchone()[0]
    total = conn.execute("SELECT COUNT(*) FROM adaptation_events").fetchone()[0]
    unpaired = conn.execute(
        "SELECT COUNT(*) FROM adaptation_events WHERE policy_verdict IS NULL"
    ).fetchone()[0]
    return {
        "total": int(total),
        "chains": int(chains),
        "by_scenario": by_scenario,
        "unpaired_decisions": int(unpaired),
    }


def record_adaptation(
    conn: sqlite3.Connection,
    gate: PolicyGate,
    *,
    correlation_id: str,
    injector_id: str,
    device_id: str,
    previous_scenario: str,
    new_scenario: str,
    trigger: str = "victim_isolated",
    topic: str | None = None,
) -> dict[str, Any]:
    """Authorise and record one technique switch on an existing chain."""
    action = ACTION_FOR_SCENARIO.get(new_scenario)
    if action is None:
        raise ValueError(f"no attack action mapped for scenario {new_scenario!r}")

    context = {
        "topic": topic,
        "correlation_id": correlation_id,
        "injector_id": injector_id,
        "adaptation_from": previous_scenario,
        "adaptation_to": new_scenario,
        "trigger": trigger,
        "chain": correlation_id,
    }
    decision = gate.authorize(
        "attack",
        action,
        device_id,
        context=context,
        now=None,
    )
    outcome = "reopened" if decision.allowed else "blocked"
    row = {
        "ts_utc": utc_now(),
        "correlation_id": correlation_id,
        "injector_id": injector_id,
        "device_id": device_id,
        "previous_scenario": previous_scenario,
        "new_scenario": new_scenario,
        "trigger": trigger,
        "outcome": outcome,
        "policy_verdict": "ALLOW" if decision.allowed else "DENY",
        "details_json": json.dumps(
            {
                "reason": decision.reason,
                "action": action,
                "topic": topic,
                "seq": latest_adaptation_seq(conn, correlation_id) + 1,
            },
            sort_keys=True,
        ),
    }
    with write_lock():
        cur = conn.execute(
            "INSERT INTO adaptation_events "
            "(ts_utc, correlation_id, injector_id, device_id, previous_scenario, "
            "new_scenario, trigger, outcome, policy_verdict, details_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row["ts_utc"], row["correlation_id"], row["injector_id"], row["device_id"],
                row["previous_scenario"], row["new_scenario"], row["trigger"],
                row["outcome"], row["policy_verdict"], row["details_json"],
            ),
        )
        conn.commit()
        row["id"] = cur.lastrowid
    return row
