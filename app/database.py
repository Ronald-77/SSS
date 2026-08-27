from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT / "data" / "sentinelflow.db"


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def db_path() -> Path:
    return Path(os.getenv("SOC_DB_PATH", str(DEFAULT_DB)))


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_ip TEXT,
    destination_ip TEXT,
    username TEXT,
    hostname TEXT,
    severity INTEGER NOT NULL DEFAULT 3,
    raw_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_ip_type ON events(source_ip, event_type, timestamp);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_no TEXT UNIQUE,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    score INTEGER NOT NULL,
    confidence INTEGER NOT NULL,
    classification TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    assigned_to TEXT,
    source_ip TEXT,
    username TEXT,
    hostname TEXT,
    mitre_tactic TEXT NOT NULL,
    mitre_technique_id TEXT NOT NULL,
    mitre_technique_name TEXT NOT NULL,
    escalation_level TEXT NOT NULL DEFAULT 'L1',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_fingerprint ON incidents(fingerprint, status);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, event_id)
);

CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    initiated_by TEXT NOT NULL,
    details TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blocklist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL UNIQUE,
    indicator_type TEXT NOT NULL DEFAULT 'ip',
    reason TEXT NOT NULL,
    incident_id INTEGER REFERENCES incidents(id) ON DELETE CASCADE,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL UNIQUE,
    target_type TEXT NOT NULL,
    reason TEXT NOT NULL,
    incident_id INTEGER REFERENCES incidents(id),
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    details TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS playbooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    trigger_technique TEXT NOT NULL,
    min_score INTEGER NOT NULL,
    steps_json TEXT NOT NULL,
    requires_approval INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    auto_generated INTEGER NOT NULL DEFAULT 0,
    incident_id INTEGER REFERENCES incidents(id),
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS mitre_techniques (
    technique_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    tactic TEXT NOT NULL,
    description TEXT,
    source_version TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS connectors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_sync TEXT,
    last_status TEXT NOT NULL DEFAULT 'never',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_intel (
    indicator TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    malicious INTEGER NOT NULL,
    details TEXT,
    checked_at TEXT NOT NULL
);
"""


BUILTIN_TECHNIQUES = [
    ("T1110", "Brute Force", "Credential Access", "Repeated attempts to gain access to accounts."),
    ("T1078", "Valid Accounts", "Defense Evasion, Persistence, Privilege Escalation, Initial Access", "Use of legitimate credentials."),
    ("T1059.001", "PowerShell", "Execution", "Abuse of PowerShell commands and scripts."),
    ("T1046", "Network Service Discovery", "Discovery", "Scanning systems and services on a network."),
    ("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration", "Moving data over a protocol outside the primary C2 channel."),
    ("T1204.002", "Malicious File", "Execution", "User execution of a malicious file."),
    ("T1486", "Data Encrypted for Impact", "Impact", "Encrypting data to interrupt availability."),
]


PLAYBOOKS = [
    (
        "pb-brute-force",
        "Brute Force Containment",
        "Enrich the IP, preserve evidence, block the source, revoke the session and escalate.",
        "T1110",
        70,
        ["enrich_ip", "preserve_evidence", "block_ip", "revoke_session", "notify_l2", "generate_report"],
        1,
    ),
    (
        "pb-malware",
        "Malware Endpoint Isolation",
        "Collect evidence, quarantine the endpoint and escalate to incident response.",
        "T1204.002",
        70,
        ["preserve_evidence", "quarantine_host", "disable_user", "notify_l2", "generate_report"],
        1,
    ),
    (
        "pb-exfiltration",
        "Data Exfiltration Response",
        "Contain the host and escalate high-volume outbound transfer for senior review.",
        "T1048",
        80,
        ["preserve_evidence", "quarantine_host", "block_ip", "notify_manager", "generate_report"],
        1,
    ),
]


def init_db() -> None:
    now = utc_now()
    with connect() as conn:
        conn.executescript(SCHEMA)
        playbook_columns = {row["name"] for row in conn.execute("PRAGMA table_info(playbooks)").fetchall()}
        if "auto_generated" not in playbook_columns:
            conn.execute("ALTER TABLE playbooks ADD COLUMN auto_generated INTEGER NOT NULL DEFAULT 0")
        if "incident_id" not in playbook_columns:
            conn.execute("ALTER TABLE playbooks ADD COLUMN incident_id INTEGER REFERENCES incidents(id)")
        if "created_at" not in playbook_columns:
            conn.execute("ALTER TABLE playbooks ADD COLUMN created_at TEXT")
        conn.executemany(
            "INSERT OR IGNORE INTO mitre_techniques "
            "(technique_id,name,tactic,description,source_version,updated_at) VALUES (?,?,?,?,?,?)",
            [(*item, "built-in", now) for item in BUILTIN_TECHNIQUES],
        )
        conn.executemany(
            "INSERT OR IGNORE INTO playbooks "
            "(id,name,description,trigger_technique,min_score,steps_json,requires_approval,enabled) "
            "VALUES (?,?,?,?,?,?,?,1)",
            [(pid, name, desc, trigger, score, json.dumps(steps), approval) for pid, name, desc, trigger, score, steps, approval in PLAYBOOKS],
        )


def rows(rows: list[sqlite3.Row] | Any) -> list[dict[str, Any]]:
    return [dict(row) for row in rows]


def audit(conn: sqlite3.Connection, actor: str, action: str, entity_type: str, entity_id: Any, details: Any = None) -> None:
    conn.execute(
        "INSERT INTO audit_log(actor,action,entity_type,entity_id,details,created_at) VALUES (?,?,?,?,?,?)",
        (actor, action, entity_type, str(entity_id), json.dumps(details) if details is not None else None, utc_now()),
    )
