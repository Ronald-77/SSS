# SentinelFlow SOC

SentinelFlow is a working enterprise-style Security Operations Center and SOAR demonstration. It ingests normalized logs, correlates detections, enriches indicators, maps behavior to MITRE ATT&CK, creates analyst cases, and executes approval-gated simulated response playbooks.

The system intentionally simulates firewall, endpoint, and identity controls. It never changes the host machine's firewall, users, or endpoints.

## Included features

- REST and batch log ingestion with idempotent event IDs
- Dynamic demonstration API that generates 20–100 varied multi-source logs per request
- Automatic simulated blocking or quarantine for suspicious, malicious, and critical demo detections
- L2/manager verdict workflow to confirm containment or pass and release false positives
- Switchable SOC L1, SOC L2, and SOC Manager demonstration identities with role-aware permissions
- Dynamic SVG flow diagrams for standard and incident-specific playbooks
- Pull-based JSON API connectors
- SQLite event, case, response, and audit persistence
- Brute-force correlation and successful-login escalation
- Encoded PowerShell, malware, port-scan, exfiltration, and ransomware detections
- Risk scores, confidence, severity, ownership, and SOC escalation levels
- MITRE ATT&CK STIX 2.1 synchronization
- Optional AbuseIPDB IP reputation checks
- Incident evidence timelines, analyst notes, and status management
- Approval-gated response playbooks
- Simulated IP blocking, endpoint quarantine, and account disabling
- Responsive enterprise SOC dashboard
- Interactive OpenAPI documentation
- Automated API tests

## Quick start

Requires Python 3.12 or newer.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m uvicorn app.main:app --reload
```

Open:

- Dashboard: <http://127.0.0.1:8000>
- API documentation: <http://127.0.0.1:8000/docs>
- Health endpoint: <http://127.0.0.1:8000/api/health>

Windows users can also run `powershell -ExecutionPolicy Bypass -File .\run.ps1`.

The first start automatically loads a safe demonstration dataset. Select **Reset demo** in the dashboard at any time to restore it.

## Recommended demonstration

1. Open **Overview** and explain the event, incident, critical, and containment metrics.
2. Select the critical brute-force incident.
3. Review its seven failed VPN logins, successful login, risk score, and MITRE mapping.
4. Add an analyst investigation note.
5. Block the source IP or escalate the incident to a manager.
6. Open **Response state** to show the simulated firewall control.
7. Open **Playbooks**, choose an eligible incident, and execute an approved playbook.
8. Open **Audit history** to show that every action has an actor and timestamp.
9. Open **MITRE ATT&CK** and synchronize the official Enterprise STIX dataset.
10. Open **Event stream** and fetch 24 dynamic logs. Each request rotates to a different primary attack scenario.

Use the **Switch** account control in the top navigation bar to demonstrate responsibilities. The dashboard, incident list, notifications, and incident-generated playbooks change with the selected role:

- **Maya Chen — SOC L1:** review evidence, comment, classify, and escalate; cannot approve containment.
- **Alex Nguyen — SOC L2:** contain non-critical incidents and run non-critical playbooks.
- **Sarah Mitchell — SOC Manager:** make critical verdicts and run critical playbooks.

L1 receives new and investigating triage cases. L2 receives high-risk, escalated, blocked, and quarantined cases. The Manager receives critical and manager-escalated cases and owns the final permanent-block or safe-release verdict for critical containment.

On the Playbooks screen, select **View diagram** to open a generated response flow. Auto-written playbooks include a final analyst-verdict decision with branches to keep containment or pass and release the entity.

## System flow

```text
Log APIs / webhooks / batch events
              │
              ▼
       Event normalization
              │
              ▼
     Detection and correlation ───── Threat-intelligence cache
              │
              ├────────────────────── MITRE ATT&CK mapping
              ▼
       Risk-scored incident
              │
       ┌──────┼────────────┐
       ▼      ▼            ▼
      L1     L2         Manager
    triage  response     oversight
              │
              ▼
     Approved SOAR playbook
              │
              ▼
 Simulated block / quarantine / disable
```

## Event format

Send one event to `POST /api/events` or up to 1,000 events to `POST /api/events/batch`:

```json
{
  "event_id": "vpn-2026-00125",
  "timestamp": "2026-08-06T10:20:30Z",
  "source": "vpn",
  "event_type": "login_failure",
  "source_ip": "198.51.100.10",
  "destination_ip": "10.20.1.10",
  "username": "administrator",
  "hostname": "vpn-gateway-01",
  "severity": 5,
  "details": {
    "reason": "invalid_password",
    "threat_confidence": 85
  }
}
```

Supported demonstration event types include:

| Event type | Detection | ATT&CK mapping |
| --- | --- | --- |
| `login_failure` | Five or more failures in ten minutes | T1110 Brute Force |
| `login_success` | Success following repeated failures | T1078 Valid Accounts |
| `process_start`, `powershell` | Encoded PowerShell command | T1059.001 PowerShell |
| `malware_detected` | EDR malware alert | T1204.002 Malicious File |
| `port_scan` | Network service scan | T1046 Network Service Discovery |
| `data_transfer` | At least 50 MB outbound | T1048 Exfiltration Over Alternative Protocol |
| `mass_file_encryption` | Ransomware-like encryption | T1486 Data Encrypted for Impact |

For a varied live demonstration, call `POST /api/demo/events?count=24`. Each request creates a new batch with unique IDs, timestamps, hosts, users, IPs, multiple normal event types, and a rotating credential, endpoint, network, or ransomware scenario. Events without detections pass normally. Suspicious, malicious, and critical demo incidents are automatically sent to the simulated response engine: credential and network attacks block the source IP, while endpoint-focused attacks quarantine the affected host. This is temporary containment: malicious cases enter the L2 queue and critical cases enter the manager queue. After reviewing the evidence, the reviewer selects **Confirm block** to retain containment or **Pass & release** to remove it and close the case as a false positive.

## Pull connector response

Create a connector from the dashboard or `POST /api/connectors`. The configured URL must return either:

```json
[{"source":"firewall","event_type":"port_scan","source_ip":"203.0.113.20","details":{"distinct_ports":30}}]
```

or:

```json
{"events":[...]}
```

Connector synchronization accepts at most 1,000 events per request. Production deployments should also use a URL allowlist, encrypted credentials, authentication, and background queues.

## Live intelligence integrations

MITRE synchronization is available from the dashboard. It retrieves Enterprise ATT&CK attack patterns from the official TAXII 2.1 API in smaller paginated responses, retries transient failures, and uses the official GitHub STIX bundle as a secondary source. The SQLite catalog is a persistent cache; if both external sources are unavailable, synchronization returns the existing local catalog instead of interrupting detection. The built-in seven-technique catalog keeps a new installation operational when offline.

To enable live IP reputation:

```powershell
$env:ABUSEIPDB_API_KEY = "your-key"
python -m uvicorn app.main:app --reload
```

Then call `GET /api/threat-intel/{ip}`. Results are cached in SQLite and become available to subsequent detections.

References:

- [MITRE ATT&CK Data & Tools](https://attack.mitre.org/resources/attack-data-and-tools/)
- [MITRE ATT&CK STIX repository](https://github.com/mitre-attack/attack-stix-data)
- [AbuseIPDB API v2 documentation](https://docs.abuseipdb.com/)

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `SOC_DB_PATH` | `data/sentinelflow.db` | SQLite database location |
| `SOC_AUTO_SEED` | `true` | Load the demonstration scenario into an empty database |
| `ABUSEIPDB_API_KEY` | unset | Enables live AbuseIPDB checks |

## Test

```powershell
python -m pytest -q
```

## Measure detection accuracy

The labeled benchmark in `evaluation/benchmark.csv` contains attack and benign cases. Run it through the same API and detection engine used by the application:

```powershell
python evaluation/measure_accuracy.py
```

The report includes accuracy, precision, recall, F1 score, false-positive rate, risk-band accuracy, and the TP/TN/FP/FN confusion matrix. The Overview dashboard also displays the current benchmark accuracy and false-positive rate. The script uses a temporary SQLite database by default, so it does not modify the normal demonstration data. These results measure the built-in synthetic benchmark; production accuracy requires a larger labeled dataset containing validated real or lab-generated events.

Detection rules accept explicit authorization context such as `authorized`, `approved`, `allowlisted`, `known_test`, `approved_job`, or a change ticket. This prevents planned scans, maintenance scripts, backups, lab test files, and approved lockouts from being raised as incidents. Authorization must be supplied by the log source; a low event severity alone does not suppress detection.

## Project structure

```text
app/
  main.py             FastAPI routes and integrations
  database.py         Schema, persistence, MITRE and playbook seeds
  detection.py        Detection, correlation and risk engine
  schemas.py          Validated API payloads
  static/             Browser SOC console
tests/test_soc.py      End-to-end API tests
evaluation/             Labeled detection benchmark and accuracy evaluator
docs/PROJECT_REPORT.md
```

## Production limitations

This is a defensible MVP, not a production SIEM. Production hardening would require SSO/MFA, enforced server-side RBAC, TLS, secret management, message queues, distributed search storage, signed audit logs, data retention policies, connector allowlists, rate limiting, high availability, real EDR/firewall adapters, and a formal change-approval process.
