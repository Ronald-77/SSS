from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from app.database import audit, connect, utc_now
from app.schemas import EventInput


ACTIVE_STATUSES = ("new", "assigned", "investigating", "contained", "escalated")


def _iso(value: datetime | None) -> str:
    if value is None:
        value = datetime.now(UTC)
    elif value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds")


def _severity(score: int) -> tuple[str, str, int]:
    if score >= 90:
        return "critical", "critical", 95
    if score >= 70:
        return "high", "malicious", 85
    if score >= 40:
        return "medium", "suspicious", 65
    return "low", "informational", 40


def explain_incident_risk(incident: Any, events: list[dict[str, Any]]) -> dict[str, Any]:
    """Explain an incident score using the same observable factors as its detection rule."""
    score = int(incident["score"])
    technique = str(incident["mitre_technique_id"])
    details = [event.get("details") or {} for event in events]
    factors: list[dict[str, str]] = []
    calculation = f"Detection rule score = {score}"

    if technique == "T1110":
        failures = sum(1 for event in events if event.get("event_type") == "login_failure")
        intel = max((int(item.get("threat_confidence", 0) or 0) for item in details), default=0)
        factors.append({"label": "Failed logins", "value": str(failures), "effect": "Correlated inside a 10-minute window"})
        factors.append({"label": "Source reputation", "value": f"{intel}%" if intel else "No high-confidence match", "effect": "+20 when confidence is 75% or higher"})
        calculation = f"min(82, 45 base + {failures} x 2 correlation" + (" + 20 threat intelligence)" if score >= 70 else ")")
        summary = "Repeated authentication failures from one source indicate password-guessing activity."
    elif technique == "T1078":
        failures = sum(1 for event in events if event.get("event_type") == "login_failure")
        intel = max((int(item.get("threat_confidence", 0) or 0) for item in details), default=0)
        factors.extend([
            {"label": "Failed logins", "value": str(failures), "effect": "Preceded a successful login"},
            {"label": "Successful login", "value": "Observed", "effect": "Possible account compromise"},
            {"label": "Threat confidence", "value": f"{intel}%" if intel else "Not available", "effect": "+8 when confidence is 75% or higher"},
        ])
        calculation = f"min(100, 82 base + {min(10, failures)} failure correlation" + (" + 8 threat intelligence)" if score >= 90 else ")")
        summary = "A successful login after repeated failures strongly suggests that an account was compromised."
    elif technique == "T1059.001":
        command = next((str(item.get("command")) for item in details if item.get("command")), "Encoded or obfuscated command")
        factors.extend([
            {"label": "Command indicator", "value": "Encoded PowerShell", "effect": "Obfuscated execution detected"},
            {"label": "Command sample", "value": command[:80], "effect": "Matched -enc, EncodedCommand, or FromBase64String"},
        ])
        calculation = "Fixed high-risk PowerShell detection score = 78"
        summary = "Encoded PowerShell can conceal payloads and is treated as high-risk execution behavior."
    elif technique == "T1204.002":
        source_severity = max((int(event.get("severity", 0) or 0) for event in events), default=0)
        actions = [str(item.get("action", "unknown")).lower() for item in details]
        failed_control = any(action in {"failed", "not_blocked", "allowed"} for action in actions)
        factors.extend([
            {"label": "EDR severity", "value": f"{source_severity} / 10", "effect": "Converted into the incident base score"},
            {"label": "Protection action", "value": next((action for action in actions if action != "unknown"), "unknown"), "effect": "+10 if malware was allowed or not blocked"},
        ])
        calculation = f"min(100, max(82, {source_severity} x 10)" + (" + 10 failed containment)" if failed_control else ")")
        summary = "Endpoint protection reported malware; failed prevention increases the likelihood of compromise."
    elif technique == "T1048":
        bytes_out = max((int(item.get("bytes_out", 0) or 0) for item in details), default=0)
        factors.extend([
            {"label": "Outbound volume", "value": f"{bytes_out / 1_000_000:.1f} MB", "effect": "Detection threshold is 50 MB"},
            {"label": "Direction", "value": "External", "effect": "Possible unauthorized data movement"},
        ])
        calculation = "Large outbound transfer detection score = 86"
        summary = "The outbound transfer substantially exceeded the project threshold and may represent exfiltration."
    elif technique == "T1046":
        ports = max((int(item.get("distinct_ports", 0) or 0) for item in details), default=0)
        intel_bonus = score > 62
        factors.extend([
            {"label": "Distinct ports", "value": str(ports), "effect": "Detection threshold is 20 ports"},
            {"label": "Reputation enhancement", "value": "Applied" if intel_bonus else "Not applied", "effect": "+15 for confidence of 75% or higher"},
        ])
        calculation = "62 discovery base" + (" + 15 threat intelligence = 77" if intel_bonus else " = 62")
        summary = "Scanning many destination ports is consistent with network service discovery."
    elif technique == "T1486":
        files = max((int(item.get("files_modified", 0) or 0) for item in details), default=0)
        extension = next((str(item.get("extension")) for item in details if item.get("extension")), "unknown")
        factors.extend([
            {"label": "Files modified", "value": str(files), "effect": "Rapid, high-volume file changes"},
            {"label": "New extension", "value": extension, "effect": "Encryption-impact indicator"},
        ])
        calculation = "Ransomware impact detection score = 98"
        summary = "Mass file encryption can cause immediate operational impact and requires urgent containment."
    else:
        factors.append({"label": "Detection confidence", "value": f"{incident['confidence']}%", "effect": "Assigned by the matching detection rule"})
        summary = str(incident["description"])

    bands = [
        {"name": "low", "range": "0-39"}, {"name": "medium", "range": "40-69"},
        {"name": "high", "range": "70-89"}, {"name": "critical", "range": "90-100"},
    ]
    return {
        "score": score,
        "severity": incident["severity"],
        "classification": incident["classification"],
        "summary": summary,
        "calculation": calculation,
        "factors": factors,
        "bands": bands,
    }


def _threat_confidence(conn: sqlite3.Connection, ip: str | None, details: dict[str, Any]) -> int:
    explicit = details.get("threat_confidence")
    if isinstance(explicit, (int, float)):
        return max(0, min(100, int(explicit)))
    if not ip:
        return 0
    row = conn.execute("SELECT confidence FROM threat_intel WHERE indicator = ?", (ip,)).fetchone()
    return int(row["confidence"]) if row else 0


def _is_authorized_activity(details: dict[str, Any]) -> bool:
    """Suppress detections with explicit, auditable maintenance/test context.

    Authorization is deliberately opt-in. A hostname, username, or low event
    severity alone is not enough to suppress a detection.
    """
    boolean_markers = ("authorized", "approved", "allowlisted", "known_test", "approved_job")
    if any(details.get(marker) is True for marker in boolean_markers):
        return True
    return bool(str(details.get("change_ticket", "")).strip())


def _open_incident(conn: sqlite3.Connection, fingerprint: str) -> sqlite3.Row | None:
    marks = ",".join("?" for _ in ACTIVE_STATUSES)
    return conn.execute(
        f"SELECT * FROM incidents WHERE fingerprint = ? AND status IN ({marks}) ORDER BY id DESC LIMIT 1",
        (fingerprint, *ACTIVE_STATUSES),
    ).fetchone()


def _playbook_steps(incident: sqlite3.Row) -> list[str]:
    technique = incident["mitre_technique_id"]
    technique_steps = {
        "T1110": ["enrich_ip", "preserve_evidence", "block_ip", "review_authentication_history", "reset_credentials"],
        "T1078": ["enrich_ip", "preserve_evidence", "block_ip", "revoke_session", "reset_credentials", "review_account_activity"],
        "T1059.001": ["preserve_evidence", "quarantine_host", "collect_process_tree", "capture_powershell_history", "scan_endpoint"],
        "T1204.002": ["preserve_evidence", "quarantine_host", "disable_user", "collect_malware_sample", "scan_endpoint"],
        "T1046": ["enrich_ip", "preserve_evidence", "block_ip", "review_firewall_activity", "search_related_hosts"],
        "T1048": ["preserve_evidence", "quarantine_host", "review_proxy_activity", "identify_transferred_data", "notify_data_owner"],
        "T1486": ["preserve_evidence", "quarantine_host", "disable_user", "isolate_shared_drives", "activate_recovery_plan"],
    }
    steps = list(technique_steps.get(technique, ["preserve_evidence", "collect_related_events", "enrich_indicators"]))
    reviewer = "manager_review" if incident["severity"] == "critical" else "l2_review"
    steps.extend([reviewer, "analyst_verdict", "generate_report"])
    return steps


def _write_auto_playbook(conn: sqlite3.Connection, incident_id: int) -> str:
    incident = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not incident:
        raise ValueError(f"Incident {incident_id} does not exist")
    playbook_id = f"auto-inc-{incident_id}"
    steps_json = json.dumps(_playbook_steps(incident))
    reviewer = "SOC Manager" if incident["severity"] == "critical" else "SOC L2"
    name = f"{incident['incident_no']} · {incident['mitre_technique_name']} Response"
    description = (
        f"Automatically drafted for {incident['incident_no']} using {incident['mitre_technique_id']}. "
        f"Review the evidence and response targets before {reviewer} approval."
    )
    min_score = 90 if incident["severity"] == "critical" else 70 if incident["severity"] == "high" else 40
    existing = conn.execute(
        "SELECT trigger_technique,min_score,steps_json,name,description FROM playbooks WHERE id=?", (playbook_id,)
    ).fetchone()
    changed = not existing or any((
        existing["trigger_technique"] != incident["mitre_technique_id"],
        int(existing["min_score"]) != min_score,
        existing["steps_json"] != steps_json,
        existing["name"] != name,
        existing["description"] != description,
    ))
    conn.execute(
        "INSERT INTO playbooks(id,name,description,trigger_technique,min_score,steps_json,requires_approval,enabled,auto_generated,incident_id,created_at) "
        "VALUES (?,?,?,?,?,?,1,1,1,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,description=excluded.description,"
        "trigger_technique=excluded.trigger_technique,min_score=excluded.min_score,steps_json=excluded.steps_json,"
        "requires_approval=1,enabled=1,auto_generated=1,incident_id=excluded.incident_id",
        (playbook_id, name, description, incident["mitre_technique_id"], min_score, steps_json, incident_id, utc_now()),
    )
    if changed:
        audit(conn, "Playbook Writer", "playbook_auto_written", "incident", incident_id, {
            "playbook_id": playbook_id, "technique": incident["mitre_technique_id"], "steps": _playbook_steps(incident),
            "approval_required": reviewer,
        })
    return playbook_id


def ensure_incident_playbooks() -> int:
    """Backfill or refresh generated playbooks for incidents already in the database."""
    with connect() as conn:
        incident_ids = [int(row["id"]) for row in conn.execute("SELECT id FROM incidents").fetchall()]
        for incident_id in incident_ids:
            _write_auto_playbook(conn, incident_id)
    return len(incident_ids)


def _upsert_incident(
    conn: sqlite3.Connection,
    event_id: int,
    event: EventInput,
    *,
    fingerprint: str,
    title: str,
    description: str,
    score: int,
    tactic: str,
    technique_id: str,
    technique_name: str,
    related_event_ids: list[int] | None = None,
) -> int:
    now = utc_now()
    severity, classification, confidence = _severity(score)
    existing = _open_incident(conn, fingerprint)
    if existing:
        incident_id = int(existing["id"])
        new_score = max(score, int(existing["score"]))
        new_severity, new_classification, new_confidence = _severity(new_score)
        level = "Manager" if new_score >= 90 else "L2" if new_score >= 70 else existing["escalation_level"]
        status = "escalated" if new_score >= 90 else existing["status"]
        conn.execute(
            "UPDATE incidents SET title=?,description=?,score=?,severity=?,classification=?,confidence=?,last_seen=?,updated_at=?,"
            "event_count=event_count+1,mitre_tactic=?,mitre_technique_id=?,mitre_technique_name=?,escalation_level=?,status=? WHERE id=?",
            (title, description, new_score, new_severity, new_classification, new_confidence, _iso(event.timestamp), now,
             tactic, technique_id, technique_name, level, status, incident_id),
        )
        change = "incident_correlated"
    else:
        cursor = conn.execute(
            "INSERT INTO incidents(incident_no,fingerprint,title,description,severity,score,confidence,classification,status,"
            "source_ip,username,hostname,mitre_tactic,mitre_technique_id,mitre_technique_name,escalation_level,"
            "first_seen,last_seen,created_at,updated_at) VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                fingerprint, title, description, severity, score, confidence, classification, "new",
                event.source_ip, event.username, event.hostname, tactic, technique_id, technique_name,
                "Manager" if score >= 90 else "L2" if score >= 70 else "L1",
                _iso(event.timestamp), _iso(event.timestamp), now, now,
            ),
        )
        incident_id = int(cursor.lastrowid)
        conn.execute("UPDATE incidents SET incident_no=? WHERE id=?", (f"INC-{incident_id:05d}", incident_id))
        change = "incident_created"
    for linked_id in set([event_id, *(related_event_ids or [])]):
        conn.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES (?,?)", (incident_id, linked_id))
    audit(conn, "Detection Engine", change, "incident", incident_id, {"rule": fingerprint.split(":", 1)[0], "score": score})
    _write_auto_playbook(conn, incident_id)
    return incident_id


def ingest_event(event: EventInput, actor: str = "API Collector") -> dict[str, Any]:
    event_uuid = event.event_id or str(uuid.uuid4())
    event_time = _iso(event.timestamp)
    raw = event.model_dump(mode="json")
    raw["timestamp"] = event_time
    incidents: list[int] = []
    with connect() as conn:
        try:
            cursor = conn.execute(
                "INSERT INTO events(event_id,timestamp,ingested_at,source,event_type,source_ip,destination_ip,username,hostname,severity,raw_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (event_uuid, event_time, utc_now(), event.source, event.event_type, event.source_ip, event.destination_ip,
                 event.username, event.hostname, event.severity, json.dumps(raw)),
            )
        except sqlite3.IntegrityError:
            prior = conn.execute("SELECT id FROM events WHERE event_id=?", (event_uuid,)).fetchone()
            return {"event_id": int(prior["id"]), "duplicate": True, "incidents": []}
        db_event_id = int(cursor.lastrowid)
        audit(conn, actor, "event_ingested", "event", db_event_id, {"source": event.source, "type": event.event_type})
        details = event.details
        intel = _threat_confidence(conn, event.source_ip, details)
        since_10m = (datetime.fromisoformat(event_time) - timedelta(minutes=10)).isoformat(timespec="seconds")

        if event.event_type == "login_failure" and event.source_ip:
            failed = conn.execute(
                "SELECT id FROM events WHERE source_ip=? AND event_type='login_failure' AND timestamp>=? ORDER BY timestamp",
                (event.source_ip, since_10m),
            ).fetchall()
            if len(failed) >= 5 and not _is_authorized_activity(details):
                score = min(82, 45 + len(failed) * 2 + (20 if intel >= 75 else 0))
                incidents.append(_upsert_incident(
                    conn, db_event_id, event, fingerprint=f"brute_force:{event.source_ip}",
                    title="Repeated authentication failures",
                    description=f"{len(failed)} failed logins from {event.source_ip} in ten minutes. Threat intelligence confidence: {intel}%.",
                    score=score, tactic="Credential Access", technique_id="T1110", technique_name="Brute Force",
                    related_event_ids=[int(row["id"]) for row in failed],
                ))

        if event.event_type == "login_success" and event.source_ip:
            failed = conn.execute(
                "SELECT id FROM events WHERE source_ip=? AND event_type='login_failure' AND timestamp>=? ORDER BY timestamp",
                (event.source_ip, since_10m),
            ).fetchall()
            if len(failed) >= 5 and not _is_authorized_activity(details):
                score = min(100, 82 + min(10, len(failed)) + (8 if intel >= 75 else 0))
                incidents.append(_upsert_incident(
                    conn, db_event_id, event, fingerprint=f"brute_force:{event.source_ip}",
                    title="Brute force followed by successful login",
                    description=f"A successful login for {event.username or 'an account'} followed {len(failed)} failures from {event.source_ip}.",
                    score=score, tactic="Initial Access", technique_id="T1078", technique_name="Valid Accounts",
                    related_event_ids=[int(row["id"]) for row in failed],
                ))

        command = str(details.get("command", "")).lower()
        if event.event_type in {"process_start", "powershell"} and ("-enc" in command or "frombase64string" in command or "encodedcommand" in command) and not _is_authorized_activity(details):
            incidents.append(_upsert_incident(
                conn, db_event_id, event, fingerprint=f"encoded_powershell:{event.hostname or event.username or event.source_ip}",
                title="Suspicious encoded PowerShell execution",
                description="An encoded or obfuscated PowerShell command was detected on the endpoint.",
                score=78, tactic="Execution", technique_id="T1059.001", technique_name="PowerShell",
            ))

        if event.event_type in {"malware_detected", "malware_alert"} and not _is_authorized_activity(details):
            score = max(82, event.severity * 10)
            if str(details.get("action", "")).lower() in {"failed", "not_blocked", "allowed"}:
                score = min(100, score + 10)
            incidents.append(_upsert_incident(
                conn, db_event_id, event, fingerprint=f"malware:{event.hostname or event.source_ip}:{details.get('hash', 'unknown')}",
                title=f"Malware detected on {event.hostname or 'endpoint'}",
                description=f"Endpoint protection reported {details.get('malware_name', 'malicious software')}; action: {details.get('action', 'unknown')}.",
                score=score, tactic="Execution", technique_id="T1204.002", technique_name="Malicious File",
            ))

        if event.event_type in {"network_connection", "data_transfer"} and int(details.get("bytes_out", 0) or 0) >= 50_000_000 and not _is_authorized_activity(details):
            megabytes = int(details["bytes_out"]) / 1_000_000
            incidents.append(_upsert_incident(
                conn, db_event_id, event, fingerprint=f"exfiltration:{event.hostname or event.source_ip}",
                title="Unusually large outbound data transfer",
                description=f"{megabytes:.1f} MB was transferred outbound to {event.destination_ip or 'an external destination'}.",
                score=86, tactic="Exfiltration", technique_id="T1048", technique_name="Exfiltration Over Alternative Protocol",
            ))

        if (event.event_type == "port_scan" or int(details.get("distinct_ports", 0) or 0) >= 20) and not _is_authorized_activity(details):
            incidents.append(_upsert_incident(
                conn, db_event_id, event, fingerprint=f"port_scan:{event.source_ip}",
                title="Network service discovery activity",
                description=f"Source {event.source_ip or 'unknown'} scanned {details.get('distinct_ports', 'multiple')} destination ports.",
                score=62 + (15 if intel >= 75 else 0), tactic="Discovery", technique_id="T1046", technique_name="Network Service Discovery",
            ))

        if event.event_type in {"ransomware", "mass_file_encryption"} and not _is_authorized_activity(details):
            incidents.append(_upsert_incident(
                conn, db_event_id, event, fingerprint=f"ransomware:{event.hostname or event.source_ip}",
                title="Possible ransomware activity",
                description="Rapid file encryption behavior requires immediate endpoint isolation and senior escalation.",
                score=98, tactic="Impact", technique_id="T1486", technique_name="Data Encrypted for Impact",
            ))

    return {"event_id": db_event_id, "event_uuid": event_uuid, "duplicate": False, "incidents": sorted(set(incidents))}
