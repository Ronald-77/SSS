from __future__ import annotations

import asyncio
import json
import os
import random
import subprocess
import sys
import uuid
from collections import Counter
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.database import audit, connect, init_db, rows, utc_now
from app.detection import ensure_incident_playbooks, explain_incident_risk, ingest_event
from app.schemas import ActionRequest, CommentInput, ConnectorInput, EventInput, IncidentUpdate, PlaybookRun


ROOT = Path(__file__).resolve().parent
MITRE_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
MITRE_TAXII_ROOT = "https://attack-taxii.mitre.org/api/v21"
MITRE_ENTERPRISE_COLLECTION = "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019"
SOC_USERS = [
    {"id": "l1-maya", "name": "Maya Chen", "role": "L1", "title": "SOC L1 Analyst", "initials": "MC"},
    {"id": "l2-alex", "name": "Alex Nguyen", "role": "L2", "title": "SOC L2 Analyst", "initials": "AN"},
    {"id": "mgr-sarah", "name": "Sarah Mitchell", "role": "Manager", "title": "SOC Manager", "initials": "SM"},
]


def _json(value: str | None, fallback: Any = None) -> Any:
    if not value:
        return fallback
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return fallback


def _effective_role(actor: str, declared_role: str | None) -> str:
    if declared_role in {"L1", "L2", "Manager"}:
        return declared_role
    lowered = actor.lower()
    if "manager" in lowered:
        return "Manager"
    if "l2" in lowered:
        return "L2"
    return "L1"


async def _request_json_with_retries(
    client: httpx.AsyncClient,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    attempts: int = 3,
) -> dict[str, Any]:
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            response = await client.get(url, params=params)
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, ValueError) as exc:
            last_error = exc
            if attempt + 1 < attempts:
                await asyncio.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"{type(last_error).__name__}: {last_error!r}") from last_error


async def _download_mitre_objects() -> tuple[list[dict[str, Any]], str]:
    """Download Enterprise ATT&CK attack patterns using paginated TAXII with a GitHub fallback."""
    taxii_headers = {"Accept": "application/taxii+json;version=2.1"}
    timeout = httpx.Timeout(90.0, connect=20.0, read=90.0, write=30.0, pool=30.0)
    transport = httpx.AsyncHTTPTransport(retries=2)
    taxii_error: Exception | None = None
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers=taxii_headers, transport=transport) as client:
            collections = await _request_json_with_retries(client, f"{MITRE_TAXII_ROOT}/collections/")
            enterprise = next(
                (item for item in collections.get("collections", []) if item.get("title", "").lower().startswith("enterprise")),
                None,
            )
            collection_id = enterprise.get("id") if enterprise else MITRE_ENTERPRISE_COLLECTION
            objects_url = f"{MITRE_TAXII_ROOT}/collections/{collection_id}/objects/"
            objects: list[dict[str, Any]] = []
            next_token: str | None = None
            for _ in range(10):
                params: dict[str, Any] = {"match[type]": "attack-pattern", "limit": 500}
                if next_token:
                    params["next"] = next_token
                page = await _request_json_with_retries(client, objects_url, params=params)
                objects.extend(page.get("objects", []))
                if not page.get("more"):
                    break
                next_token = str(page.get("next", ""))
                if not next_token:
                    raise RuntimeError("TAXII response indicated more data but did not provide a next token")
            else:
                raise RuntimeError("TAXII pagination exceeded the safety limit")
            if not objects:
                raise RuntimeError("TAXII returned no Enterprise attack patterns")
            return objects, f"{MITRE_TAXII_ROOT}/collections/{collection_id}/objects/"
    except Exception as exc:
        taxii_error = exc

    github_timeout = httpx.Timeout(180.0, connect=30.0, read=180.0, write=30.0, pool=30.0)
    try:
        async with httpx.AsyncClient(timeout=github_timeout, follow_redirects=True, transport=httpx.AsyncHTTPTransport(retries=3)) as client:
            bundle = await _request_json_with_retries(client, MITRE_STIX_URL, attempts=2)
            objects = [item for item in bundle.get("objects", []) if item.get("type") == "attack-pattern"]
            if not objects:
                raise RuntimeError("GitHub STIX bundle contained no attack patterns")
            return objects, MITRE_STIX_URL
    except Exception as github_error:
        raise RuntimeError(f"TAXII failed ({taxii_error!r}); GitHub fallback failed ({github_error!r})") from github_error


def _seed_demo() -> None:
    with connect() as conn:
        if conn.execute("SELECT COUNT(*) AS count FROM events").fetchone()["count"]:
            return
    now = datetime.now(UTC)
    attacker = "185.220.101.45"
    for index in range(7):
        ingest_event(EventInput(
            timestamp=now - timedelta(minutes=9, seconds=-index * 25), source="vpn", event_type="login_failure",
            source_ip=attacker, destination_ip="10.20.1.10", username="a.chen", hostname="vpn-gateway-01", severity=5,
            details={"reason": "invalid_password", "threat_confidence": 91},
        ), "Demo Generator")
    ingest_event(EventInput(
        timestamp=now - timedelta(minutes=5), source="vpn", event_type="login_success", source_ip=attacker,
        destination_ip="10.20.1.10", username="a.chen", hostname="vpn-gateway-01", severity=8,
        details={"mfa": "bypassed", "threat_confidence": 91},
    ), "Demo Generator")
    ingest_event(EventInput(
        timestamp=now - timedelta(minutes=42), source="edr", event_type="process_start", source_ip="10.20.4.27",
        username="m.santos", hostname="FIN-WS-027", severity=7,
        details={"process": "powershell.exe", "command": "powershell.exe -EncodedCommand SQBFAFgA...", "parent": "winword.exe"},
    ), "Demo Generator")
    ingest_event(EventInput(
        timestamp=now - timedelta(hours=2), source="edr", event_type="malware_detected", source_ip="10.20.5.19",
        username="svc-reports", hostname="APP-SRV-02", severity=9,
        details={"malware_name": "Demo.Loader", "hash": "f4c3b00c-demo-sha256", "action": "not_blocked"},
    ), "Demo Generator")
    ingest_event(EventInput(
        timestamp=now - timedelta(hours=3), source="firewall", event_type="port_scan", source_ip="198.51.100.77",
        destination_ip="10.20.0.0/24", severity=6, details={"distinct_ports": 34, "threat_confidence": 48},
    ), "Demo Generator")
    ingest_event(EventInput(
        timestamp=now - timedelta(hours=5), source="proxy", event_type="data_transfer", source_ip="10.20.7.44",
        destination_ip="203.0.113.88", username="r.kim", hostname="ENG-WS-044", severity=8,
        details={"bytes_out": 148_000_000, "protocol": "HTTPS", "domain": "upload-demo.invalid"},
    ), "Demo Generator")
    with connect() as conn:
        first = conn.execute("SELECT id FROM incidents WHERE mitre_technique_id='T1059.001' LIMIT 1").fetchone()
        if first:
            conn.execute("UPDATE incidents SET status='investigating', assigned_to='Maya (L1)' WHERE id=?", (first["id"],))
        audit(conn, "System", "demo_seeded", "system", "demo", {"scenario": "enterprise SOC showcase"})


def _dynamic_demo_events(count: int, batch_number: int) -> tuple[str, str, list[EventInput]]:
    """Build a unique, multi-source log batch with a rotating attack scenario."""
    batch_id = uuid.uuid4().hex[:10]
    rng = random.Random(uuid.uuid4().int)
    now = datetime.now(UTC)
    users = ["a.chen", "j.patel", "m.santos", "r.kim", "svc-backup", "l.nguyen", "d.owens"]
    departments = ["FIN", "HR", "ENG", "OPS", "SALES"]
    external_networks = ["198.51.100", "203.0.113"]

    def internal_ip() -> str:
        return f"10.20.{rng.randint(1, 12)}.{rng.randint(10, 240)}"

    def external_ip() -> str:
        return f"{rng.choice(external_networks)}.{rng.randint(10, 240)}"

    def host() -> str:
        return f"{rng.choice(departments)}-WS-{rng.randint(10, 199):03d}"

    events: list[EventInput] = []
    scenario_index = batch_number % 4
    scenario_names = ["Credential compromise", "Endpoint execution", "Network discovery and exfiltration", "Ransomware impact"]
    scenario = scenario_names[scenario_index]

    if scenario_index == 0:
        attacker, victim, account = external_ip(), "VPN-GW-01", rng.choice(users[:4])
        for index in range(6):
            events.append(EventInput(
                event_id=f"dyn-{batch_id}-attack-{index}", timestamp=now - timedelta(seconds=130 - index * 12),
                source="vpn", event_type="login_failure", source_ip=attacker, destination_ip="10.20.1.10",
                username=account, hostname=victim, severity=5,
                details={"reason": rng.choice(["invalid_password", "bad_credentials"]), "country": rng.choice(["NL", "DE", "US"]), "threat_confidence": rng.randint(82, 96)},
            ))
        events.append(EventInput(
            event_id=f"dyn-{batch_id}-attack-success", timestamp=now - timedelta(seconds=42), source="vpn",
            event_type="login_success", source_ip=attacker, destination_ip="10.20.1.10", username=account,
            hostname=victim, severity=9, details={"mfa": "bypassed", "new_device": True, "threat_confidence": rng.randint(82, 96)},
        ))
    elif scenario_index == 1:
        endpoint, endpoint_ip, account = host(), internal_ip(), rng.choice(users)
        events.extend([
            EventInput(
                event_id=f"dyn-{batch_id}-attack-powershell", timestamp=now - timedelta(seconds=95), source="edr",
                event_type="process_start", source_ip=endpoint_ip, username=account, hostname=endpoint, severity=8,
                details={"process": "powershell.exe", "parent": rng.choice(["winword.exe", "outlook.exe"]), "command": "powershell.exe -EncodedCommand SQBFAFgA..."},
            ),
            EventInput(
                event_id=f"dyn-{batch_id}-attack-malware", timestamp=now - timedelta(seconds=31), source="edr",
                event_type="malware_detected", source_ip=endpoint_ip, username=account, hostname=endpoint, severity=9,
                details={"malware_name": rng.choice(["Demo.Loader", "Lab.Dropper", "Test.Beacon"]), "hash": uuid.uuid4().hex, "action": "not_blocked"},
            ),
        ])
    elif scenario_index == 2:
        scanner, endpoint, endpoint_ip = external_ip(), host(), internal_ip()
        events.extend([
            EventInput(
                event_id=f"dyn-{batch_id}-attack-scan", timestamp=now - timedelta(seconds=104), source="firewall",
                event_type="port_scan", source_ip=scanner, destination_ip="10.20.0.0/24", severity=7,
                details={"distinct_ports": rng.randint(24, 80), "protocol": "TCP", "threat_confidence": rng.randint(75, 92)},
            ),
            EventInput(
                event_id=f"dyn-{batch_id}-attack-exfil", timestamp=now - timedelta(seconds=38), source="proxy",
                event_type="data_transfer", source_ip=endpoint_ip, destination_ip=external_ip(), username=rng.choice(users),
                hostname=endpoint, severity=8, details={"bytes_out": rng.randint(70_000_000, 240_000_000), "protocol": "HTTPS", "category": "newly_registered_domain"},
            ),
        ])
    else:
        endpoint = host()
        events.append(EventInput(
            event_id=f"dyn-{batch_id}-attack-ransomware", timestamp=now - timedelta(seconds=35), source="edr",
            event_type="mass_file_encryption", source_ip=internal_ip(), username=rng.choice(users), hostname=endpoint,
            severity=10, details={"files_modified": rng.randint(900, 4200), "extension": rng.choice([".locked", ".encrypted", ".restore"]), "process": f"{uuid.uuid4().hex[:7]}.exe"},
        ))

    benign_templates = [
        ("firewall", "connection_allowed", lambda: {"destination_port": rng.choice([80, 443, 53]), "protocol": "TCP", "action": "allow"}),
        ("dns", "dns_query", lambda: {"query": rng.choice(["login.microsoftonline.com", "updates.example.org", "intranet.corp"]), "response_code": "NOERROR"}),
        ("proxy", "web_request", lambda: {"method": "GET", "status": rng.choice([200, 204, 304]), "bytes_out": rng.randint(500, 9000)}),
        ("vpn", "login_success", lambda: {"mfa": "passed", "device_trusted": True}),
        ("edr", "process_start", lambda: {"process": rng.choice(["explorer.exe", "chrome.exe", "teams.exe"]), "parent": "explorer.exe", "command": ""}),
        ("cloud", "file_access", lambda: {"operation": "read", "repository": rng.choice(["finance", "engineering", "shared"])}),
        ("email", "email_received", lambda: {"spam_score": rng.randint(0, 3), "attachment": False}),
        ("edr", "endpoint_heartbeat", lambda: {"agent_status": "healthy", "definitions": "current"}),
        ("iam", "role_assumed", lambda: {"role": rng.choice(["reader", "developer", "support"]), "result": "success"}),
        ("dhcp", "lease_assigned", lambda: {"lease_seconds": 86400, "network": "corporate"}),
        ("identity", "mfa_success", lambda: {"method": rng.choice(["push", "totp", "security_key"])}),
        ("database", "query_completed", lambda: {"duration_ms": rng.randint(5, 450), "rows": rng.randint(0, 500)}),
        ("proxy", "data_transfer", lambda: {"bytes_out": rng.randint(2_000, 2_000_000), "protocol": "HTTPS"}),
        ("windows", "service_start", lambda: {"service": rng.choice(["wuauserv", "bits", "eventlog"]), "signed": True}),
    ]
    remaining = count - len(events)
    for index in range(remaining):
        source, event_type, details_factory = benign_templates[index % len(benign_templates)]
        source_ip = internal_ip()
        events.append(EventInput(
            event_id=f"dyn-{batch_id}-normal-{index}", timestamp=now - timedelta(seconds=rng.randint(1, 300)),
            source=source, event_type=event_type, source_ip=source_ip,
            destination_ip=external_ip() if source in {"firewall", "proxy", "dns"} else None,
            username=rng.choice(users), hostname=host(), severity=rng.randint(1, 4), details=details_factory(),
        ))
    events.sort(key=lambda item: item.timestamp or now)
    return batch_id, scenario, events


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    if os.getenv("SOC_AUTO_SEED", "true").lower() == "true":
        _seed_demo()
    ensure_incident_playbooks()
    yield


app = FastAPI(
    title="SentinelFlow SOC",
    description="Enterprise SOC monitoring, detection, case management and automated response MVP.",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8000", "http://127.0.0.1:8000"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(ROOT / "static" / "index.html")


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "healthy", "service": "SentinelFlow SOC", "time": utc_now()}


@app.get("/api/soc/users")
def soc_users() -> list[dict[str, str]]:
    """Return the switchable demonstration SOC identities and roles."""
    return SOC_USERS


@app.get("/api/dashboard")
def dashboard() -> dict[str, Any]:
    with connect() as conn:
        event_count = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
        open_count = conn.execute("SELECT COUNT(*) AS c FROM incidents WHERE status NOT IN ('resolved','closed')").fetchone()["c"]
        critical_count = conn.execute("SELECT COUNT(*) AS c FROM incidents WHERE severity='critical' AND status NOT IN ('resolved','closed')").fetchone()["c"]
        contained_count = conn.execute("SELECT COUNT(*) AS c FROM incidents WHERE status='contained'").fetchone()["c"]
        incident_rows = rows(conn.execute("SELECT * FROM incidents ORDER BY updated_at DESC LIMIT 8").fetchall())
        severity_rows = rows(conn.execute("SELECT severity,COUNT(*) AS count FROM incidents GROUP BY severity").fetchall())
        source_rows = rows(conn.execute("SELECT source,COUNT(*) AS count FROM events GROUP BY source ORDER BY count DESC").fetchall())
        tactic_rows = rows(conn.execute("SELECT mitre_tactic AS tactic,COUNT(*) AS count FROM incidents GROUP BY mitre_tactic ORDER BY count DESC LIMIT 6").fetchall())
        action_rows = rows(conn.execute("SELECT * FROM actions ORDER BY created_at DESC LIMIT 6").fetchall())
        since = (datetime.now(UTC) - timedelta(hours=24)).isoformat(timespec="seconds")
        hourly = rows(conn.execute(
            "SELECT substr(timestamp,1,13) AS hour,COUNT(*) AS count FROM events WHERE timestamp>=? GROUP BY hour ORDER BY hour", (since,)
        ).fetchall())
    return {
        "metrics": {"events": event_count, "open_incidents": open_count, "critical": critical_count, "contained": contained_count},
        "incidents": incident_rows, "severity": severity_rows, "sources": source_rows, "tactics": tactic_rows,
        "recent_actions": action_rows, "event_timeline": hourly,
    }


@app.get("/api/evaluation")
def evaluation_metrics() -> dict[str, Any]:
    """Run the labeled detection benchmark in an isolated temporary database."""
    evaluator = ROOT.parent / "evaluation" / "measure_accuracy.py"
    if not evaluator.exists():
        raise HTTPException(503, "Detection evaluation benchmark is not installed")
    try:
        result = subprocess.run(
            [sys.executable, str(evaluator), "--json"],
            cwd=ROOT.parent,
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(504, "Detection evaluation timed out") from exc
    if result.returncode:
        raise HTTPException(500, f"Detection evaluation failed: {result.stderr[-500:]}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise HTTPException(500, "Detection evaluation returned invalid output") from exc


@app.get("/api/notifications")
def notifications(limit: int = Query(20, ge=1, le=100)) -> list[dict[str, Any]]:
    """Build actionable SOC notifications from current cases and response actions."""
    items: list[dict[str, Any]] = []
    with connect() as conn:
        incident_rows = conn.execute(
            "SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?", (limit,)
        ).fetchall()
        action_rows = conn.execute(
            "SELECT a.*,i.incident_no,i.severity AS incident_severity,i.status AS incident_status,"
            "i.escalation_level,i.classification FROM actions a JOIN incidents i ON i.id=a.incident_id "
            "ORDER BY a.created_at DESC LIMIT ?", (max(5, limit // 2),)
        ).fetchall()
    for incident in incident_rows:
        if incident["status"] == "contained":
            heading = "Critical verdict required" if incident["severity"] == "critical" else "Containment awaiting L2 review"
            message = f"{incident['incident_no']} is temporarily contained. Confirm the block or pass and release it."
        elif incident["status"] == "escalated":
            heading = f"Incident escalated to {incident['escalation_level']}"
            message = f"{incident['incident_no']}: {incident['title']}"
        elif incident["status"] in {"closed", "resolved"}:
            heading = "Incident closed"
            message = f"{incident['incident_no']} was classified as {incident['classification'].replace('_', ' ')}."
        elif incident["severity"] == "critical":
            heading = "New critical incident"
            message = f"{incident['incident_no']} requires immediate manager attention."
        else:
            heading = "Incident requires triage"
            message = f"{incident['incident_no']}: {incident['title']}"
        items.append({
            "id": f"incident-{incident['id']}-{incident['updated_at']}",
            "kind": "incident",
            "title": heading,
            "message": message,
            "severity": incident["severity"],
            "incident_severity": incident["severity"],
            "incident_status": incident["status"],
            "escalation_level": incident["escalation_level"],
            "classification": incident["classification"],
            "incident_id": incident["id"],
            "created_at": incident["updated_at"],
        })
    for action in action_rows:
        items.append({
            "id": f"action-{action['id']}",
            "kind": "response",
            "title": f"Response: {action['action_type'].replace('_', ' ').title()}",
            "message": f"{action['incident_no']} · {action['target']} · {action['initiated_by']}",
            "severity": "high" if action["action_type"] in {"block_ip", "quarantine_host", "disable_user"} else "medium",
            "incident_severity": action["incident_severity"],
            "incident_status": action["incident_status"],
            "escalation_level": action["escalation_level"],
            "classification": action["classification"],
            "incident_id": action["incident_id"],
            "created_at": action["created_at"],
        })
    items.sort(key=lambda item: item["created_at"], reverse=True)
    return items[:limit]


@app.post("/api/events", status_code=201)
def create_event(event: EventInput) -> dict[str, Any]:
    return ingest_event(event)


@app.post("/api/events/batch", status_code=201)
def create_event_batch(events: list[EventInput]) -> dict[str, Any]:
    if len(events) > 1000:
        raise HTTPException(413, "Batch limit is 1,000 events")
    results = [ingest_event(event) for event in events]
    return {"accepted": len(results), "incidents": sorted({incident for result in results for incident in result["incidents"]}), "results": results}


@app.get("/api/events")
def list_events(limit: int = Query(100, ge=1, le=500), source: str | None = None, event_type: str | None = None) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if source:
        clauses.append("source=?")
        params.append(source)
    if event_type:
        clauses.append("event_type=?")
        params.append(event_type)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with connect() as conn:
        data = rows(conn.execute(f"SELECT * FROM events {where} ORDER BY timestamp DESC LIMIT ?", (*params, limit)).fetchall())
    for item in data:
        item["details"] = _json(item.pop("raw_json"), {}).get("details", {})
    return data


@app.get("/api/incidents")
def list_incidents(status: str | None = None, severity: str | None = None, limit: int = Query(100, ge=1, le=500)) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status and status != "all":
        clauses.append("status=?")
        params.append(status)
    if severity and severity != "all":
        clauses.append("severity=?")
        params.append(severity)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with connect() as conn:
        return rows(conn.execute(f"SELECT * FROM incidents {where} ORDER BY score DESC,updated_at DESC LIMIT ?", (*params, limit)).fetchall())


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: int) -> dict[str, Any]:
    with connect() as conn:
        incident = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not incident:
            raise HTTPException(404, "Incident not found")
        events = rows(conn.execute(
            "SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id=e.id WHERE ie.incident_id=? ORDER BY e.timestamp DESC",
            (incident_id,),
        ).fetchall())
        for event in events:
            event["details"] = _json(event.pop("raw_json"), {}).get("details", {})
        action_list = rows(conn.execute("SELECT * FROM actions WHERE incident_id=? ORDER BY created_at DESC", (incident_id,)).fetchall())
        audit_entries = rows(conn.execute(
            "SELECT * FROM audit_log WHERE entity_type='incident' AND entity_id=? ORDER BY created_at DESC", (str(incident_id),)
        ).fetchall())
        technique = conn.execute("SELECT * FROM mitre_techniques WHERE technique_id=?", (incident["mitre_technique_id"],)).fetchone()
    return {
        "incident": dict(incident), "events": events, "actions": action_list, "audit": audit_entries,
        "technique": dict(technique) if technique else None,
        "risk_explanation": explain_incident_risk(incident, events),
    }


@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id: int, update: IncidentUpdate) -> dict[str, Any]:
    changes = update.model_dump(exclude_none=True, exclude={"actor", "note"})
    with connect() as conn:
        current = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not current:
            raise HTTPException(404, "Incident not found")
        if changes:
            fields = ",".join(f"{key}=?" for key in changes)
            conn.execute(f"UPDATE incidents SET {fields},updated_at=? WHERE id=?", (*changes.values(), utc_now(), incident_id))
        audit(conn, update.actor, "incident_updated", "incident", incident_id, {"changes": changes, "note": update.note})
        result = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    return dict(result)


@app.post("/api/incidents/{incident_id}/comments", status_code=201)
def comment_incident(incident_id: int, body: CommentInput) -> dict[str, str]:
    with connect() as conn:
        if not conn.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone():
            raise HTTPException(404, "Incident not found")
        audit(conn, body.actor, "analyst_comment", "incident", incident_id, {"comment": body.comment})
    return {"status": "recorded"}


def _record_action(conn: Any, incident: Any, action: str, target: str, actor: str, reason: str) -> None:
    now = utc_now()
    conn.execute(
        "INSERT INTO actions(incident_id,action_type,target,status,initiated_by,details,created_at) VALUES (?,?,?,?,?,?,?)",
        (incident["id"], action, target, "completed", actor, reason, now),
    )
    if action == "block_ip":
        conn.execute(
            "INSERT INTO blocklist(indicator,indicator_type,reason,incident_id,active,created_at) VALUES (?,?,?,?,1,?) "
            "ON CONFLICT(indicator) DO UPDATE SET active=1,reason=excluded.reason,incident_id=excluded.incident_id",
            (target, "ip", reason, incident["id"], now),
        )
    elif action in {"quarantine_host", "disable_user"}:
        conn.execute(
            "INSERT INTO quarantines(target,target_type,reason,incident_id,active,created_at) VALUES (?,?,?,?,1,?) "
            "ON CONFLICT(target) DO UPDATE SET active=1,reason=excluded.reason,incident_id=excluded.incident_id",
            (target, "host" if action == "quarantine_host" else "user", reason, incident["id"], now),
        )
    audit(conn, actor, action, "incident", incident["id"], {"target": target, "reason": reason, "mode": "simulated"})


def _auto_respond_to_demo_batch(incident_ids: list[int]) -> dict[str, Any]:
    """Apply safe simulated containment to suspicious or malicious demo incidents."""
    summary: dict[str, Any] = {
        "blocked": [], "quarantined": [], "skipped": [], "contained_incidents": [], "review_queue": [],
    }
    handled_targets: set[tuple[str, str]] = set()
    network_techniques = {"T1110", "T1078", "T1046"}
    with connect() as conn:
        for incident_id in incident_ids:
            incident = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not incident or incident["classification"] not in {"suspicious", "malicious", "critical"}:
                continue
            if incident["mitre_technique_id"] in network_techniques and incident["source_ip"]:
                action, target = "block_ip", incident["source_ip"]
            elif incident["hostname"]:
                action, target = "quarantine_host", incident["hostname"]
            elif incident["source_ip"]:
                action, target = "block_ip", incident["source_ip"]
            else:
                summary["skipped"].append({"incident_id": incident_id, "reason": "no response target"})
                continue
            key = (action, target)
            reason = f"Automatic simulated containment for {incident['classification']} dynamic-demo detection"
            if key not in handled_targets:
                _record_action(conn, incident, action, target, "Automated Response Engine", reason)
                handled_targets.add(key)
                destination = "blocked" if action == "block_ip" else "quarantined"
                summary[destination].append({"incident_id": incident_id, "target": target})
            reviewer = "SOC Manager" if incident["severity"] == "critical" else "SOC L2"
            conn.execute(
                "UPDATE incidents SET status='contained',escalation_level=?,updated_at=? WHERE id=?",
                ("Manager" if incident["severity"] == "critical" else "L2", utc_now(), incident_id),
            )
            summary["contained_incidents"].append(incident_id)
            summary["review_queue"].append({
                "incident_id": incident_id,
                "reviewer": reviewer,
                "decision_required": "confirm_block_or_release",
            })
    return summary


@app.post("/api/incidents/{incident_id}/actions", status_code=201)
def execute_action(incident_id: int, request: ActionRequest) -> dict[str, Any]:
    with connect() as conn:
        incident = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not incident:
            raise HTTPException(404, "Incident not found")
        if request.action in {"block_ip", "quarantine_host", "disable_user"} and int(incident["score"]) < 70:
            raise HTTPException(409, "Containment requires an incident risk score of 70 or higher")
        role = _effective_role(request.actor, request.role)
        if request.action in {"block_ip", "quarantine_host", "disable_user", "confirm_block", "release_as_safe", "release"} and role == "L1":
            raise HTTPException(403, "SOC L1 can triage and escalate but cannot approve containment decisions")
        if request.action in {"confirm_block", "release_as_safe"} and incident["severity"] == "critical" and role != "Manager":
            raise HTTPException(403, "Critical containment verdicts require SOC Manager approval")
        target = ""
        new_status = incident["status"]
        new_level = incident["escalation_level"]
        if request.action == "block_ip":
            target = incident["source_ip"] or ""
        elif request.action == "quarantine_host":
            target = incident["hostname"] or ""
        elif request.action == "disable_user":
            target = incident["username"] or ""
        elif request.action == "escalate_l2":
            target, new_status, new_level = "SOC L2 queue", "escalated", "L2"
        elif request.action == "escalate_manager":
            target, new_status, new_level = "SOC Manager queue", "escalated", "Manager"
        elif request.action == "confirm_block":
            target = incident["source_ip"] or incident["hostname"] or incident["username"] or incident["incident_no"]
            new_status = "contained"
            if incident["classification"] == "suspicious":
                conn.execute("UPDATE incidents SET classification='malicious',severity='high' WHERE id=?", (incident_id,))
        elif request.action == "release_as_safe":
            target = incident["hostname"] or incident["source_ip"] or incident["username"] or incident["incident_no"]
            new_status = "closed"
            conn.execute("UPDATE blocklist SET active=0 WHERE incident_id=?", (incident_id,))
            conn.execute("UPDATE quarantines SET active=0 WHERE incident_id=?", (incident_id,))
            conn.execute("UPDATE incidents SET classification='false_positive' WHERE id=?", (incident_id,))
        elif request.action == "mark_false_positive":
            target, new_status = incident["incident_no"], "closed"
            conn.execute("UPDATE blocklist SET active=0 WHERE incident_id=?", (incident_id,))
            conn.execute("UPDATE quarantines SET active=0 WHERE incident_id=?", (incident_id,))
            conn.execute("UPDATE incidents SET classification='false_positive' WHERE id=?", (incident_id,))
        elif request.action == "release":
            target = incident["hostname"] or incident["source_ip"] or incident["username"] or "unknown"
            conn.execute("UPDATE blocklist SET active=0 WHERE incident_id=?", (incident_id,))
            conn.execute("UPDATE quarantines SET active=0 WHERE incident_id=?", (incident_id,))
        if not target:
            raise HTTPException(409, f"Incident has no target for {request.action}")
        _record_action(conn, incident, request.action, target, request.actor, request.reason)
        if request.action in {"block_ip", "quarantine_host", "disable_user"}:
            new_status = "contained"
        conn.execute("UPDATE incidents SET status=?,escalation_level=?,updated_at=? WHERE id=?", (new_status, new_level, utc_now(), incident_id))
    return {"status": "completed", "action": request.action, "target": target, "mode": "simulated"}


@app.get("/api/response-state")
def response_state() -> dict[str, Any]:
    with connect() as conn:
        return {
            "blocked": rows(conn.execute("SELECT * FROM blocklist WHERE active=1 ORDER BY created_at DESC").fetchall()),
            "quarantined": rows(conn.execute("SELECT * FROM quarantines WHERE active=1 ORDER BY created_at DESC").fetchall()),
        }


@app.get("/api/playbooks")
def list_playbooks() -> list[dict[str, Any]]:
    with connect() as conn:
        items = rows(conn.execute(
            "SELECT p.*,i.incident_no,i.title AS incident_title,i.status AS incident_status,i.severity AS incident_severity "
            "FROM playbooks p LEFT JOIN incidents i ON i.id=p.incident_id WHERE p.enabled=1 "
            "ORDER BY p.auto_generated DESC,p.created_at DESC,p.name"
        ).fetchall())
    for item in items:
        item["steps"] = _json(item.pop("steps_json"), [])
        item["requires_approval"] = bool(item["requires_approval"])
        item["auto_generated"] = bool(item.get("auto_generated"))
    return items


@app.post("/api/playbooks/{playbook_id}/execute", status_code=201)
def run_playbook(playbook_id: str, request: PlaybookRun) -> dict[str, Any]:
    with connect() as conn:
        playbook = conn.execute("SELECT * FROM playbooks WHERE id=? AND enabled=1", (playbook_id,)).fetchone()
        incident = conn.execute("SELECT * FROM incidents WHERE id=?", (request.incident_id,)).fetchone()
        if not playbook:
            raise HTTPException(404, "Playbook not found")
        if not incident:
            raise HTTPException(404, "Incident not found")
        if playbook["incident_id"] is not None and int(playbook["incident_id"]) != request.incident_id:
            raise HTTPException(409, f"This generated playbook belongs to incident {playbook['incident_id']}")
        if int(incident["score"]) < int(playbook["min_score"]):
            raise HTTPException(409, f"Playbook requires a risk score of {playbook['min_score']} or higher")
        role = _effective_role(request.actor, request.role)
        if role == "L1":
            raise HTTPException(403, "SOC L1 can review playbooks but execution requires L2 or Manager approval")
        if incident["severity"] == "critical" and role != "Manager":
            raise HTTPException(403, "Critical incident playbooks require SOC Manager approval")
        if playbook["requires_approval"] and not request.approved:
            raise HTTPException(409, "This playbook requires analyst approval")
        executed: list[dict[str, str]] = []
        for step in _json(playbook["steps_json"], []):
            target = incident["incident_no"]
            status = "completed"
            if step == "block_ip":
                target = incident["source_ip"]
                if target:
                    _record_action(conn, incident, step, target, request.actor, f"Approved playbook: {playbook['name']}")
                else:
                    status = "skipped: no IP"
            elif step == "quarantine_host":
                target = incident["hostname"]
                if target:
                    _record_action(conn, incident, step, target, request.actor, f"Approved playbook: {playbook['name']}")
                else:
                    status = "skipped: no host"
            elif step == "disable_user":
                target = incident["username"]
                if target:
                    _record_action(conn, incident, step, target, request.actor, f"Approved playbook: {playbook['name']}")
                else:
                    status = "skipped: no user"
            else:
                _record_action(conn, incident, step, target, request.actor, f"Approved playbook: {playbook['name']}")
            executed.append({"step": step, "status": status, "target": target or "none"})
        new_level = "Manager" if "notify_manager" in _json(playbook["steps_json"], []) else "L2"
        conn.execute("UPDATE incidents SET status='contained',escalation_level=?,updated_at=? WHERE id=?", (new_level, utc_now(), incident["id"]))
        audit(conn, request.actor, "playbook_executed", "incident", incident["id"], {"playbook": playbook_id, "steps": executed})
    return {"status": "completed", "mode": "simulated", "steps": executed}


@app.get("/api/mitre")
def mitre_techniques(search: str | None = None, limit: int = Query(100, ge=1, le=1000)) -> list[dict[str, Any]]:
    with connect() as conn:
        if search:
            pattern = f"%{search}%"
            return rows(conn.execute(
                "SELECT * FROM mitre_techniques WHERE technique_id LIKE ? OR name LIKE ? OR tactic LIKE ? ORDER BY technique_id LIMIT ?",
                (pattern, pattern, pattern, limit),
            ).fetchall())
        return rows(conn.execute("SELECT * FROM mitre_techniques ORDER BY technique_id LIMIT ?", (limit,)).fetchall())


@app.post("/api/mitre/sync")
async def sync_mitre() -> dict[str, Any]:
    try:
        objects, source = await _download_mitre_objects()
    except Exception as exc:
        with connect() as conn:
            cached_count = int(conn.execute("SELECT COUNT(*) AS count FROM mitre_techniques").fetchone()["count"])
            audit(conn, "System Administrator", "mitre_sync_fallback", "integration", "mitre", {
                "cached_techniques": cached_count, "error": str(exc)[:1000],
            })
        return {
            "status": "using_local_cache",
            "techniques": cached_count,
            "source": "local database",
            "warning": "External MITRE services were unavailable; the existing local ATT&CK catalog remains active.",
        }
    technique_versions: dict[str, tuple[str, tuple[str, str, str, str, str, str]]] = {}
    now = utc_now()
    for item in objects:
        if item.get("type") != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        external = next((ref for ref in item.get("external_references", []) if ref.get("source_name") == "mitre-attack"), {})
        technique_id = external.get("external_id")
        if not technique_id:
            continue
        tactics = ", ".join(phase.get("phase_name", "").replace("-", " ").title() for phase in item.get("kill_chain_phases", []))
        technique = (technique_id, item.get("name", "Unknown"), tactics or "Unmapped", item.get("description", "")[:4000], item.get("x_mitre_version", "STIX 2.1"), now)
        modified = str(item.get("modified", ""))
        current = technique_versions.get(technique_id)
        if current is None or modified >= current[0]:
            technique_versions[technique_id] = (modified, technique)
    techniques = [value[1] for value in technique_versions.values()]
    with connect() as conn:
        # A successful full sync replaces the catalog so revoked, deprecated,
        # or removed techniques do not remain as stale local records.
        conn.execute("DELETE FROM mitre_techniques")
        conn.executemany(
            "INSERT INTO mitre_techniques(technique_id,name,tactic,description,source_version,updated_at) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(technique_id) DO UPDATE SET name=excluded.name,tactic=excluded.tactic,description=excluded.description,"
            "source_version=excluded.source_version,updated_at=excluded.updated_at",
            techniques,
        )
        audit(conn, "System Administrator", "mitre_synced", "integration", "mitre", {"techniques": len(techniques), "source": source})
    return {"status": "synchronized", "techniques": len(techniques), "source": source}


@app.get("/api/threat-intel/{indicator}")
async def check_threat_intel(indicator: str, refresh: bool = False) -> dict[str, Any]:
    with connect() as conn:
        cached = conn.execute("SELECT * FROM threat_intel WHERE indicator=?", (indicator,)).fetchone()
        if cached and not refresh:
            result = dict(cached)
            result["details"] = _json(result["details"], {})
            result["cached"] = True
            return result
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        raise HTTPException(503, "Set ABUSEIPDB_API_KEY to enable live IP reputation checks")
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": indicator, "maxAgeInDays": 90},
                headers={"Key": api_key, "Accept": "application/json"},
            )
            response.raise_for_status()
            data = response.json().get("data", {})
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(502, f"Threat-intelligence check failed: {exc}") from exc
    confidence = int(data.get("abuseConfidenceScore", 0))
    with connect() as conn:
        conn.execute(
            "INSERT INTO threat_intel(indicator,provider,confidence,malicious,details,checked_at) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(indicator) DO UPDATE SET confidence=excluded.confidence,malicious=excluded.malicious,details=excluded.details,checked_at=excluded.checked_at",
            (indicator, "AbuseIPDB", confidence, int(confidence >= 75), json.dumps(data), utc_now()),
        )
        audit(conn, "Threat Intel Engine", "indicator_enriched", "indicator", indicator, {"provider": "AbuseIPDB", "confidence": confidence})
    return {"indicator": indicator, "provider": "AbuseIPDB", "confidence": confidence, "malicious": confidence >= 75, "details": data, "cached": False}


@app.get("/api/connectors")
def list_connectors() -> list[dict[str, Any]]:
    with connect() as conn:
        return rows(conn.execute("SELECT * FROM connectors ORDER BY created_at DESC").fetchall())


@app.post("/api/connectors", status_code=201)
def create_connector(connector: ConnectorInput) -> dict[str, Any]:
    if not connector.url.startswith(("https://", "http://")):
        raise HTTPException(422, "Connector URL must use HTTP or HTTPS")
    with connect() as conn:
        cursor = conn.execute(
            "INSERT INTO connectors(name,source,url,enabled,last_status,created_at) VALUES (?,?,?,?,?,?)",
            (connector.name, connector.source, connector.url, int(connector.enabled), "never", utc_now()),
        )
        audit(conn, "System Administrator", "connector_created", "connector", cursor.lastrowid, {"name": connector.name, "url": connector.url})
        result = conn.execute("SELECT * FROM connectors WHERE id=?", (cursor.lastrowid,)).fetchone()
    return dict(result)


@app.post("/api/connectors/{connector_id}/sync")
async def sync_connector(connector_id: int) -> dict[str, Any]:
    with connect() as conn:
        connector = conn.execute("SELECT * FROM connectors WHERE id=?", (connector_id,)).fetchone()
    if not connector:
        raise HTTPException(404, "Connector not found")
    if not connector["enabled"]:
        raise HTTPException(409, "Connector is disabled")
    try:
        async with httpx.AsyncClient(timeout=20, follow_redirects=True) as client:
            response = await client.get(connector["url"], headers={"Accept": "application/json"})
            response.raise_for_status()
            payload = response.json()
        items = payload if isinstance(payload, list) else payload.get("events", [])
        if not isinstance(items, list):
            raise ValueError("Response must be an event array or an object containing an events array")
        accepted, rejected, incident_ids = 0, 0, set()
        for item in items[:1000]:
            try:
                item.setdefault("source", connector["source"])
                result = ingest_event(EventInput.model_validate(item), f"Connector: {connector['name']}")
                accepted += 1
                incident_ids.update(result["incidents"])
            except Exception:
                rejected += 1
        status = f"ok: {accepted} accepted, {rejected} rejected"
    except (httpx.HTTPError, ValueError) as exc:
        status = f"failed: {str(exc)[:160]}"
        with connect() as conn:
            conn.execute("UPDATE connectors SET last_sync=?,last_status=? WHERE id=?", (utc_now(), status, connector_id))
        raise HTTPException(502, status) from exc
    with connect() as conn:
        conn.execute("UPDATE connectors SET last_sync=?,last_status=? WHERE id=?", (utc_now(), status, connector_id))
        audit(conn, "Connector Service", "connector_synced", "connector", connector_id, {"accepted": accepted, "rejected": rejected})
    return {"status": status, "accepted": accepted, "rejected": rejected, "incidents": sorted(incident_ids)}


@app.get("/api/audit")
def audit_history(limit: int = Query(100, ge=1, le=500)) -> list[dict[str, Any]]:
    with connect() as conn:
        items = rows(conn.execute("SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall())
    for item in items:
        item["details"] = _json(item["details"], item["details"])
    return items


@app.post("/api/demo/reset")
def reset_demo() -> dict[str, str]:
    with connect() as conn:
        # Generated playbooks reference incidents. Remove those drafts first while
        # preserving the three built-in response templates.
        conn.execute("DELETE FROM playbooks WHERE auto_generated=1")
        for table in ("incident_events", "actions", "blocklist", "quarantines", "audit_log", "incidents", "events", "threat_intel"):
            conn.execute(f"DELETE FROM {table}")
    _seed_demo()
    return {"status": "demo reset"}


@app.post("/api/demo/events", status_code=201)
def generate_dynamic_demo_events(count: int = Query(24, ge=20, le=100)) -> dict[str, Any]:
    """Generate varied telemetry through the same ingestion and detection path as external APIs."""
    with connect() as conn:
        batch_number = int(conn.execute(
            "SELECT COUNT(*) AS count FROM audit_log WHERE action='dynamic_demo_generated'"
        ).fetchone()["count"])
    batch_id, scenario, events = _dynamic_demo_events(count, batch_number)
    results = [ingest_event(event, "Dynamic Demo API") for event in events]
    incident_ids = sorted({incident for result in results for incident in result["incidents"]})
    alerting_events = sum(1 for result in results if result["incidents"])
    response_summary = _auto_respond_to_demo_batch(incident_ids)
    response_summary["events_passed"] = len(events) - alerting_events
    response_summary["alerting_events"] = alerting_events
    event_types = dict(Counter(event.event_type for event in events))
    sources = dict(Counter(event.source for event in events))
    with connect() as conn:
        audit(conn, "Dynamic Demo API", "dynamic_demo_generated", "event_batch", batch_id, {
            "scenario": scenario, "generated": len(events), "event_types": event_types, "incidents": incident_ids,
            "automatic_response": response_summary,
        })
    return {
        "batch_id": batch_id,
        "scenario": scenario,
        "generated": len(events),
        "unique_event_types": len(event_types),
        "event_types": event_types,
        "sources": sources,
        "incidents": incident_ids,
        "automatic_response": response_summary,
    }


@app.get("/api/demo/connector-feed")
def demo_connector_feed(count: int = Query(24, ge=20, le=100)) -> dict[str, Any]:
    """Return fresh normalized JSON telemetry for testing the pull connector."""
    with connect() as conn:
        batch_number = int(conn.execute(
            "SELECT COUNT(*) AS count FROM audit_log WHERE action='demo_connector_feed_served'"
        ).fetchone()["count"])
    batch_id, scenario, events = _dynamic_demo_events(count, batch_number)
    with connect() as conn:
        audit(conn, "Connector Test Feed", "demo_connector_feed_served", "event_batch", batch_id, {
            "scenario": scenario, "generated": len(events),
        })
    return {
        "feed": "SentinelFlow local connector test feed",
        "batch_id": batch_id,
        "scenario": scenario,
        "events": [event.model_dump(mode="json") for event in events],
    }
