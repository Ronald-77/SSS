from __future__ import annotations

from fastapi.testclient import TestClient
import pytest
import app.main as main_module

from app.main import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("SOC_AUTO_SEED", "false")
    with TestClient(app) as test_client:
        yield test_client


def test_health_and_empty_dashboard(client: TestClient):
    assert client.get("/api/health").json()["status"] == "healthy"
    metrics = client.get("/api/dashboard").json()["metrics"]
    assert metrics == {"events": 0, "open_incidents": 0, "critical": 0, "contained": 0}


def test_brute_force_correlation_creates_one_critical_incident(client: TestClient):
    ip = "198.51.100.10"
    for number in range(6):
        response = client.post("/api/events", json={
            "event_id": f"failure-{number}",
            "source": "vpn",
            "event_type": "login_failure",
            "source_ip": ip,
            "username": "administrator",
            "hostname": "vpn-01",
            "severity": 5,
            "details": {"threat_confidence": 90},
        })
        assert response.status_code == 201
    response = client.post("/api/events", json={
        "event_id": "successful-login",
        "source": "vpn",
        "event_type": "login_success",
        "source_ip": ip,
        "username": "administrator",
        "hostname": "vpn-01",
        "severity": 9,
        "details": {"threat_confidence": 90},
    })
    assert response.status_code == 201

    incidents = client.get("/api/incidents").json()
    assert len(incidents) == 1
    assert incidents[0]["severity"] == "critical"
    assert incidents[0]["mitre_technique_id"] == "T1078"
    assert incidents[0]["event_count"] == 3
    detail = client.get(f"/api/incidents/{incidents[0]['id']}").json()
    risk = detail["risk_explanation"]
    assert risk["score"] == incidents[0]["score"]
    assert risk["severity"] == "critical"
    assert "82 base" in risk["calculation"]
    assert any(factor["label"] == "Successful login" for factor in risk["factors"])


def test_containment_policy_rejects_low_risk_case(client: TestClient):
    response = client.post("/api/events", json={
        "source": "firewall",
        "event_type": "port_scan",
        "source_ip": "203.0.113.31",
        "details": {"distinct_ports": 21},
    })
    incident_id = response.json()["incidents"][0]
    action = client.post(f"/api/incidents/{incident_id}/actions", json={
        "action": "block_ip",
        "actor": "L1 Analyst",
        "reason": "Test",
    })
    assert action.status_code == 409


def test_approved_playbook_records_simulated_controls(client: TestClient):
    event = client.post("/api/events", json={
        "source": "edr",
        "event_type": "malware_detected",
        "source_ip": "10.1.1.8",
        "hostname": "TEST-WS-08",
        "username": "test.user",
        "severity": 9,
        "details": {"malware_name": "Demo.Test", "action": "not_blocked"},
    }).json()
    incident_id = event["incidents"][0]
    denied = client.post("/api/playbooks/pb-malware/execute", json={
        "incident_id": incident_id, "actor": "SOC Manager", "role": "Manager", "approved": False,
    })
    assert denied.status_code == 409
    allowed = client.post("/api/playbooks/pb-malware/execute", json={
        "incident_id": incident_id, "actor": "SOC Manager", "role": "Manager", "approved": True,
    })
    assert allowed.status_code == 201
    assert allowed.json()["mode"] == "simulated"
    state = client.get("/api/response-state").json()
    assert state["quarantined"][0]["target"] == "TEST-WS-08"


def test_duplicate_event_is_idempotent(client: TestClient):
    payload = {"event_id": "same-event", "source": "proxy", "event_type": "request", "severity": 2}
    assert client.post("/api/events", json=payload).json()["duplicate"] is False
    assert client.post("/api/events", json=payload).json()["duplicate"] is True
    assert client.get("/api/dashboard").json()["metrics"]["events"] == 1


def test_dynamic_demo_api_generates_unique_rotating_batches(client: TestClient):
    first = client.post("/api/demo/events?count=24")
    assert first.status_code == 201
    first_data = first.json()
    assert first_data["generated"] == 24
    assert first_data["scenario"] == "Credential compromise"
    assert first_data["unique_event_types"] >= 10
    assert first_data["incidents"]
    assert first_data["automatic_response"]["events_passed"] > 0
    assert len(first_data["automatic_response"]["blocked"]) == 1
    first_incident = client.get(f"/api/incidents/{first_data['incidents'][0]}").json()["incident"]
    assert first_incident["status"] == "contained"

    second = client.post("/api/demo/events?count=24")
    assert second.status_code == 201
    second_data = second.json()
    assert second_data["generated"] == 24
    assert second_data["scenario"] == "Endpoint execution"
    assert second_data["batch_id"] != first_data["batch_id"]
    assert len(second_data["automatic_response"]["quarantined"]) == 1

    third_data = client.post("/api/demo/events?count=24").json()
    assert third_data["scenario"] == "Network discovery and exfiltration"
    assert third_data["automatic_response"]["blocked"]
    assert third_data["automatic_response"]["quarantined"]

    fourth_data = client.post("/api/demo/events?count=24").json()
    assert fourth_data["scenario"] == "Ransomware impact"
    assert fourth_data["automatic_response"]["quarantined"]

    events = client.get("/api/events?limit=100").json()
    assert len(events) == 96
    assert len({event["event_id"] for event in events}) == 96
    state = client.get("/api/response-state").json()
    assert state["blocked"]
    assert state["quarantined"]


def test_manager_can_confirm_automatic_critical_block(client: TestClient):
    batch = client.post("/api/demo/events?count=20").json()
    incident_id = batch["incidents"][0]
    incident = client.get(f"/api/incidents/{incident_id}").json()["incident"]
    assert incident["severity"] == "critical"
    assert incident["status"] == "contained"
    assert incident["escalation_level"] == "Manager"

    verdict = client.post(f"/api/incidents/{incident_id}/actions", json={
        "action": "confirm_block",
        "actor": "SOC Manager",
        "reason": "Evidence confirms a compromised account; retain containment.",
    })
    assert verdict.status_code == 201
    assert client.get("/api/response-state").json()["blocked"]


def test_manager_can_pass_and_release_automatic_containment(client: TestClient):
    batch = client.post("/api/demo/events?count=20").json()
    incident_id = batch["incidents"][0]
    assert client.get("/api/response-state").json()["blocked"]

    verdict = client.post(f"/api/incidents/{incident_id}/actions", json={
        "action": "release_as_safe",
        "actor": "SOC Manager",
        "reason": "Approved penetration test activity; release the temporary block.",
    })
    assert verdict.status_code == 201
    incident = client.get(f"/api/incidents/{incident_id}").json()["incident"]
    assert incident["status"] == "closed"
    assert incident["classification"] == "false_positive"
    assert client.get("/api/response-state").json()["blocked"] == []


def test_incident_playbook_is_auto_written_linked_and_approval_gated(client: TestClient):
    ransomware = client.post("/api/events", json={
        "source": "edr",
        "event_type": "mass_file_encryption",
        "source_ip": "10.20.8.41",
        "hostname": "LEGAL-WS-041",
        "username": "legal.user",
        "severity": 10,
        "details": {"files_modified": 2200, "extension": ".locked"},
    }).json()
    ransomware_id = ransomware["incidents"][0]
    other = client.post("/api/events", json={
        "source": "firewall", "event_type": "port_scan", "source_ip": "203.0.113.90",
        "details": {"distinct_ports": 25},
    }).json()
    other_id = other["incidents"][0]

    playbooks = client.get("/api/playbooks").json()
    generated = next(item for item in playbooks if item["incident_id"] == ransomware_id)
    assert generated["id"] == f"auto-inc-{ransomware_id}"
    assert generated["auto_generated"] is True
    assert generated["trigger_technique"] == "T1486"
    assert "quarantine_host" in generated["steps"]
    assert "manager_review" in generated["steps"]

    wrong_case = client.post(f"/api/playbooks/{generated['id']}/execute", json={
        "incident_id": other_id, "actor": "SOC Manager", "approved": True,
    })
    assert wrong_case.status_code == 409
    unapproved = client.post(f"/api/playbooks/{generated['id']}/execute", json={
        "incident_id": ransomware_id, "actor": "SOC Manager", "approved": False,
    })
    assert unapproved.status_code == 409
    approved = client.post(f"/api/playbooks/{generated['id']}/execute", json={
        "incident_id": ransomware_id, "actor": "SOC Manager", "approved": True,
    })
    assert approved.status_code == 201
    assert client.get("/api/response-state").json()["quarantined"][0]["target"] == "LEGAL-WS-041"


def test_demo_reset_removes_generated_playbooks_and_preserves_templates(client: TestClient):
    client.post("/api/demo/events?count=24")
    before = client.get("/api/playbooks").json()
    assert any(item["auto_generated"] for item in before)

    reset = client.post("/api/demo/reset")
    assert reset.status_code == 200
    assert reset.json()["status"] == "demo reset"

    after = client.get("/api/playbooks").json()
    standard_ids = {item["id"] for item in after if not item["auto_generated"]}
    assert standard_ids == {"pb-brute-force", "pb-malware", "pb-exfiltration"}
    incidents = client.get("/api/incidents").json()
    generated = [item for item in after if item["auto_generated"]]
    assert len(incidents) == 5
    assert len(generated) == 5


def test_soc_account_roles_enforce_response_permissions(client: TestClient):
    users = client.get("/api/soc/users").json()
    assert {user["role"] for user in users} == {"L1", "L2", "Manager"}

    event = client.post("/api/events", json={
        "source": "edr", "event_type": "process_start", "source_ip": "10.20.3.30",
        "hostname": "OPS-WS-030", "username": "operator",
        "details": {"command": "powershell.exe -EncodedCommand SQBFAFgA"},
    }).json()
    incident_id = event["incidents"][0]
    l1 = client.post(f"/api/incidents/{incident_id}/actions", json={
        "action": "quarantine_host", "actor": "Maya Chen (L1)", "role": "L1", "reason": "Triage",
    })
    assert l1.status_code == 403
    l2 = client.post(f"/api/incidents/{incident_id}/actions", json={
        "action": "quarantine_host", "actor": "Alex Nguyen (L2)", "role": "L2", "reason": "Approved containment",
    })
    assert l2.status_code == 201

    critical = client.post("/api/demo/events?count=20").json()["incidents"][0]
    l2_verdict = client.post(f"/api/incidents/{critical}/actions", json={
        "action": "confirm_block", "actor": "Alex Nguyen (L2)", "role": "L2", "reason": "Review complete",
    })
    assert l2_verdict.status_code == 403
    manager_verdict = client.post(f"/api/incidents/{critical}/actions", json={
        "action": "confirm_block", "actor": "Sarah Mitchell (Manager)", "role": "Manager", "reason": "Confirmed critical threat",
    })
    assert manager_verdict.status_code == 201


def test_mitre_sync_imports_taxii_objects(client: TestClient, monkeypatch):
    async def fake_download():
        return ([{
            "type": "attack-pattern",
            "name": "Test Technique",
            "description": "Synthetic TAXII test object",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}],
            "kill_chain_phases": [{"phase_name": "credential-access"}],
            "x_mitre_version": "1.0",
        }], "https://attack-taxii.mitre.org/test")

    monkeypatch.setattr(main_module, "_download_mitre_objects", fake_download)
    result = client.post("/api/mitre/sync")
    assert result.status_code == 200
    assert result.json()["status"] == "synchronized"
    assert result.json()["techniques"] == 1
    technique = client.get("/api/mitre?search=T9999").json()[0]
    assert technique["name"] == "Test Technique"


def test_mitre_sync_uses_local_cache_when_external_services_fail(client: TestClient, monkeypatch):
    async def failed_download():
        raise RuntimeError("simulated external outage")

    monkeypatch.setattr(main_module, "_download_mitre_objects", failed_download)
    result = client.post("/api/mitre/sync")
    assert result.status_code == 200
    assert result.json()["status"] == "using_local_cache"
    assert result.json()["techniques"] == 7


def test_notification_feed_contains_actionable_incidents_and_responses(client: TestClient):
    assert client.get("/api/notifications").json() == []
    batch = client.post("/api/demo/events?count=20").json()
    incident_id = batch["incidents"][0]

    notifications = client.get("/api/notifications").json()
    incident_notice = next(item for item in notifications if item["kind"] == "incident")
    response_notice = next(item for item in notifications if item["kind"] == "response")
    assert incident_notice["incident_id"] == incident_id
    assert incident_notice["title"] == "Critical verdict required"
    assert incident_notice["incident_severity"] == "critical"
    assert incident_notice["incident_status"] == "contained"
    assert incident_notice["escalation_level"] == "Manager"
    assert response_notice["incident_id"] == incident_id
    assert response_notice["title"].startswith("Response:")
    assert response_notice["incident_severity"] == "critical"
    assert response_notice["incident_status"] == "contained"
    assert response_notice["escalation_level"] == "Manager"


def test_demo_connector_feed_returns_fresh_normalized_events(client: TestClient):
    first = client.get("/api/demo/connector-feed?count=24")
    second = client.get("/api/demo/connector-feed?count=24")
    assert first.status_code == 200
    assert second.status_code == 200
    first_body, second_body = first.json(), second.json()
    assert len(first_body["events"]) == 24
    assert len(second_body["events"]) == 24
    assert first_body["batch_id"] != second_body["batch_id"]
    assert first_body["scenario"] != second_body["scenario"]
    required = {"event_id", "timestamp", "source", "event_type", "severity", "details"}
    assert required.issubset(first_body["events"][0])
