# SentinelFlow SOC — Project Report

## Abstract

SentinelFlow demonstrates how an enterprise Security Operations Center can combine security information and event management, threat intelligence, case management, MITRE ATT&CK, and security orchestration in one workflow. The platform collects normalized logs through APIs, correlates activity into risk-scored incidents, assigns incidents to SOC tiers, and gives analysts evidence-driven containment options. Response actions are simulated, approval-gated, and auditable.

## Problem statement

Security teams receive events from many disconnected systems. A high number of raw alerts makes it difficult to recognize multi-event attacks, prioritize limited analyst time, and respond consistently. A SOC platform should connect telemetry, detection context, threat knowledge, analyst decisions, escalation, and controlled response.

## Objectives

1. Accept logs from several normalized API sources.
2. Correlate related events instead of generating one alert for every log.
3. Prioritize cases using transparent risk and confidence scores.
4. Map observed behaviors to MITRE ATT&CK techniques.
5. Model L1, L2, senior, and manager workflows.
6. Contain high-confidence threats using approved playbooks.
7. Preserve evidence and analyst actions in an audit trail.
8. Provide a dashboard suitable for a SOC demonstration.

## Architecture

SentinelFlow uses a modular monolith for a simple, reliable academic deployment:

- FastAPI exposes ingestion, case, response, integration, and reporting APIs.
- Pydantic validates and normalizes external event payloads.
- The correlation engine queries a ten-minute activity window and maintains incident fingerprints.
- SQLite stores events, incidents, evidence links, response state, MITRE content, and audit entries.
- A static browser client provides the SOC console without a frontend build process.
- HTTPX connects to MITRE STIX, AbuseIPDB, and configured log APIs.

The modular-monolith design is appropriate for an MVP. The ingestion, detection, intelligence, case, and response modules can later be separated into services without changing the conceptual data flow.

## Risk model

Risk is determined from observable conditions rather than from MITRE ATT&CK itself. MITRE describes adversary behavior but does not declare a specific log malicious.

The demonstration engine incorporates:

- rule severity;
- event frequency;
- successful activity after repeated failures;
- threat-intelligence confidence;
- response status reported by endpoint protection; and
- behavioral magnitude, such as outbound byte volume.

The resulting scores are classified as:

| Score | Classification | Workflow |
| ---: | --- | --- |
| 0–39 | Informational | Store and monitor |
| 40–69 | Suspicious | L1 investigation |
| 70–89 | Malicious | L2 containment eligibility |
| 90–100 | Critical | Senior or manager escalation |

## Case lifecycle

```text
New → Assigned → Investigating → Contained → Resolved → Closed
                          └────→ Escalated ───────────────┘
```

Every incident includes an identifier, detection summary, source indicators, affected entity, risk score, confidence, classification, MITRE mapping, evidence, assigned analyst, escalation level, actions, and an audit timeline.

## SOC organization model

- L1 validates detections, checks evidence, records notes, assigns classification, and escalates.
- L2 performs deeper investigation and approves scoped containment.
- Senior responders handle advanced attacks and coordinate technical response.
- SOC managers receive critical escalations and supervise business-impacting decisions.
- Administrators manage integrations, detection content, identities, and permissions.

The UI demonstrates these responsibilities through case assignment, analyst attribution, escalation targets, and response approvals. A production implementation must enforce them with server-side SSO and RBAC.

## Automation safeguards

Automatic response can create operational harm when detection confidence is poor. SentinelFlow therefore applies four controls:

1. Containment is rejected below a risk score of 70.
2. Playbooks require explicit analyst approval.
3. Only preconfigured steps can run.
4. All external controls are simulated and audited.

This model can later support real adapters after each playbook and integration passes organizational testing and change approval.

## Demonstration scenario

The built-in dataset represents multiple enterprise detections. Its central narrative is a suspicious VPN source producing seven password failures and then a successful privileged login. Threat-intelligence confidence raises the initial risk. Correlation merges the events into one critical case, transitions the behavior from T1110 Brute Force to T1078 Valid Accounts, and escalates it for management attention.

The analyst can then review evidence, record findings, block the simulated source, escalate, or run a response playbook. The response-state screen confirms containment and the audit screen shows the complete chain of decisions.

## Testing

Automated tests cover:

- empty-system health and metrics;
- multi-event brute-force correlation;
- critical escalation after a successful login;
- rejection of containment for a low-risk incident;
- rejection of unapproved playbook execution;
- endpoint quarantine after approved execution; and
- idempotent handling of duplicate events.

## Ethical and security considerations

- Demonstration IPs and event data must not be used to attribute real people.
- Raw logs may contain personal or confidential information and require access control and retention policies.
- Threat-intelligence scores are supporting evidence, not proof of malicious intent.
- Blocking and quarantine should be reversible and proportional.
- AI-generated incident summaries or playbook suggestions require human validation.
- API credentials must be stored in a secret manager rather than in source code or connector records.

## Future improvements

- OpenSearch-backed high-volume telemetry search
- Kafka or Redis Streams ingestion queues
- Sigma rule import and validation
- OIDC single sign-on, MFA, and enforced RBAC
- Real firewall, EDR, IAM, email, and ticketing adapters
- Detection-as-code version control and peer review
- Signed, append-only audit storage
- ATT&CK Navigator coverage layers
- Asset inventory and business-criticality scoring
- Machine-learning anomaly detection with explainable features
- Incident PDF reports and executive metrics

## Conclusion

SentinelFlow proves the full defensive workflow rather than only displaying logs: ingestion, correlation, prioritization, knowledge mapping, analyst investigation, escalation, controlled response, and governance. Its safe simulation mode makes the project suitable for classroom demonstration while its API-first structure provides a credible path toward a larger enterprise system.

