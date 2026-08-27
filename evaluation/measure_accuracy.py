"""Measure SentinelFlow's rule-based detection against a labeled benchmark.

Run from the project root with:

    python evaluation/measure_accuracy.py

The benchmark uses a temporary SQLite database by default, so it does not
modify the normal demonstration database.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_PATH = ROOT / "evaluation" / "benchmark.csv"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def cases(path: Path = BENCHMARK_PATH) -> list[dict[str, Any]]:
    """Load labeled cases from CSV, with an embedded fallback for portability."""
    if path.exists():
        grouped: dict[str, dict[str, Any]] = {}
        with path.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                case_id = row["case_id"]
                if case_id not in grouped:
                    grouped[case_id] = {
                        "id": case_id,
                        "description": row["description"],
                        "expected_attack": row["expected_attack"].strip().lower() == "true",
                        "expected_band": row["expected_band"].strip().lower(),
                        "events": [],
                    }
                case = grouped[case_id]
                event: dict[str, Any] = {
                    "event_id": row["event_id"],
                    "source": row["source"],
                    "event_type": row["event_type"],
                    "severity": int(row["severity"] or 3),
                }
                for field in ("timestamp", "source_ip", "destination_ip", "username", "hostname"):
                    if row.get(field):
                        event[field] = row[field]
                event["details"] = json.loads(row["details"] or "{}")
                case["events"].append(event)
        return list(grouped.values())

    # Fallback used only if the CSV is copied out of the repository.
    """Return labeled cases covering the built-in rules and benign activity."""
    return [
        {
            "id": "attack-brute-force",
            "description": "Five failed logins from one source",
            "expected_attack": True,
            "expected_band": "medium",
            "events": [
                {"event_id": f"eval-bf-{n}", "source": "vpn", "event_type": "login_failure",
                 "source_ip": "198.51.100.11", "username": "eval.user", "severity": 5}
                for n in range(5)
            ],
        },
        {
            "id": "attack-account-compromise",
            "description": "Repeated failures followed by a successful login",
            "expected_attack": True,
            "expected_band": "high",
            "events": [
                *[
                    {"event_id": f"eval-success-{n}", "source": "vpn", "event_type": "login_failure",
                     "source_ip": "198.51.100.12", "username": "eval.admin", "severity": 5}
                    for n in range(5)
                ],
                {"event_id": "eval-success-final", "source": "vpn", "event_type": "login_success",
                 "source_ip": "198.51.100.12", "username": "eval.admin", "severity": 9},
            ],
        },
        {
            "id": "attack-powershell",
            "description": "Encoded PowerShell command",
            "expected_attack": True,
            "expected_band": "high",
            "events": [{
                "event_id": "eval-ps", "source": "edr", "event_type": "process_start",
                "source_ip": "10.20.1.11", "hostname": "EVAL-PS-01", "username": "eval.user",
                "severity": 8, "details": {"command": "powershell.exe -EncodedCommand SQBFAFgA"},
            }],
        },
        {
            "id": "attack-malware",
            "description": "Malware alert that was not blocked",
            "expected_attack": True,
            "expected_band": "critical",
            "events": [{
                "event_id": "eval-malware", "source": "edr", "event_type": "malware_detected",
                "source_ip": "10.20.1.12", "hostname": "EVAL-MAL-01", "username": "eval.user",
                "severity": 9, "details": {"malware_name": "Evaluation.Loader", "action": "not_blocked"},
            }],
        },
        {
            "id": "attack-port-scan",
            "description": "Network service scan",
            "expected_attack": True,
            "expected_band": "medium",
            "events": [{
                "event_id": "eval-scan", "source": "firewall", "event_type": "port_scan",
                "source_ip": "198.51.100.13", "destination_ip": "10.20.0.0/24", "severity": 6,
                "details": {"distinct_ports": 25},
            }],
        },
        {
            "id": "attack-exfiltration",
            "description": "Outbound transfer greater than 50 MB",
            "expected_attack": True,
            "expected_band": "high",
            "events": [{
                "event_id": "eval-exfil", "source": "proxy", "event_type": "data_transfer",
                "source_ip": "10.20.1.14", "destination_ip": "203.0.113.14", "hostname": "EVAL-EXF-01",
                "username": "eval.user", "severity": 8,
                "details": {"bytes_out": 80_000_000, "protocol": "HTTPS"},
            }],
        },
        {
            "id": "attack-ransomware",
            "description": "Mass file encryption",
            "expected_attack": True,
            "expected_band": "critical",
            "events": [{
                "event_id": "eval-ransomware", "source": "edr", "event_type": "mass_file_encryption",
                "source_ip": "10.20.1.15", "hostname": "EVAL-RAN-01", "username": "eval.user",
                "severity": 10, "details": {"files_modified": 1200, "extension": ".locked"},
            }],
        },
        {
            "id": "benign-single-login",
            "description": "One ordinary failed login",
            "expected_attack": False,
            "expected_band": "low",
            "events": [{
                "event_id": "eval-benign-login", "source": "vpn", "event_type": "login_failure",
                "source_ip": "10.20.2.11", "username": "eval.user", "severity": 3,
            }],
        },
        {
            "id": "benign-powershell",
            "description": "Normal PowerShell command",
            "expected_attack": False,
            "expected_band": "low",
            "events": [{
                "event_id": "eval-benign-ps", "source": "edr", "event_type": "process_start",
                "source_ip": "10.20.2.12", "hostname": "EVAL-NORMAL-01", "severity": 3,
                "details": {"process": "powershell.exe", "command": "Get-Process"},
            }],
        },
        {
            "id": "benign-small-transfer",
            "description": "Small routine data transfer",
            "expected_attack": False,
            "expected_band": "low",
            "events": [{
                "event_id": "eval-benign-transfer", "source": "proxy", "event_type": "data_transfer",
                "source_ip": "10.20.2.13", "destination_ip": "203.0.113.13", "severity": 2,
                "details": {"bytes_out": 2_000_000, "protocol": "HTTPS"},
            }],
        },
        {
            "id": "benign-small-scan",
            "description": "Connection involving only a few ports",
            "expected_attack": False,
            "expected_band": "low",
            "events": [{
                "event_id": "eval-benign-scan", "source": "firewall", "event_type": "network_connection",
                "source_ip": "10.20.2.14", "destination_ip": "10.20.0.10", "severity": 2,
                "details": {"distinct_ports": 3},
            }],
        },
        {
            "id": "benign-dns",
            "description": "Routine DNS query",
            "expected_attack": False,
            "expected_band": "low",
            "events": [{
                "event_id": "eval-benign-dns", "source": "dns", "event_type": "dns_query",
                "source_ip": "10.20.2.15", "severity": 1,
                "details": {"query": "updates.example.org", "response_code": "NOERROR"},
            }],
        },
    ]


def band(score: int | None) -> str:
    if score is None or score < 40:
        return "low"
    if score < 70:
        return "medium"
    if score < 90:
        return "high"
    return "critical"


def percentage(value: float) -> str:
    return f"{value * 100:.1f}%"


def evaluate(db_path: Path, dataset_path: Path = BENCHMARK_PATH) -> dict[str, Any]:
    os.environ["SOC_DB_PATH"] = str(db_path)
    os.environ["SOC_AUTO_SEED"] = "false"

    from fastapi.testclient import TestClient
    from app.main import app

    results: list[dict[str, Any]] = []
    with TestClient(app) as client:
        for case in cases(dataset_path):
            incident_ids: set[int] = set()
            for event in case["events"]:
                response = client.post("/api/events", json=event)
                response.raise_for_status()
                incident_ids.update(response.json()["incidents"])

            incidents = [client.get(f"/api/incidents/{incident_id}").json()["incident"] for incident_id in incident_ids]
            score = max((int(item["score"]) for item in incidents), default=None)
            detected = bool(incidents)
            results.append({
                "id": case["id"],
                "description": case["description"],
                "expected_attack": case["expected_attack"],
                "expected_band": case["expected_band"],
                "detected": detected,
                "actual_band": band(score),
                "score": score,
            })

    tp = sum(item["expected_attack"] and item["detected"] for item in results)
    tn = sum(not item["expected_attack"] and not item["detected"] for item in results)
    fp = sum(not item["expected_attack"] and item["detected"] for item in results)
    fn = sum(item["expected_attack"] and not item["detected"] for item in results)
    total = len(results)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    false_positive_rate = fp / (fp + tn) if fp + tn else 0.0
    risk_band_accuracy = sum(item["expected_band"] == item["actual_band"] for item in results) / total

    return {
        "cases": results,
        "metrics": {
            "total": total,
            "true_positive": tp,
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,
            "accuracy": (tp + tn) / total if total else 0.0,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "false_positive_rate": false_positive_rate,
            "risk_band_accuracy": risk_band_accuracy,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, help="SQLite path to use instead of a temporary database")
    parser.add_argument("--dataset", type=Path, default=BENCHMARK_PATH, help="CSV file containing labeled benchmark cases")
    parser.add_argument("--json", action="store_true", help="Print machine-readable metrics")
    args = parser.parse_args()

    if args.db:
        args.db.parent.mkdir(parents=True, exist_ok=True)
        report = evaluate(args.db, args.dataset)
        temporary = False
    else:
        with tempfile.TemporaryDirectory(prefix="sentinelflow-eval-") as directory:
            report = evaluate(Path(directory) / "evaluation.db", args.dataset)
        temporary = True

    metrics = report["metrics"]
    if args.json:
        print(json.dumps({"dataset": str(args.dataset), "metrics": metrics}))
        return

    print("SentinelFlow detection benchmark")
    print(f"Cases: {metrics['total']} ({sum(item['expected_attack'] for item in report['cases'])} attacks, "
          f"{sum(not item['expected_attack'] for item in report['cases'])} benign)")
    print(f"Accuracy:             {percentage(metrics['accuracy'])}")
    print(f"Precision:            {percentage(metrics['precision'])}")
    print(f"Recall:               {percentage(metrics['recall'])}")
    print(f"F1 score:             {percentage(metrics['f1'])}")
    print(f"False-positive rate:  {percentage(metrics['false_positive_rate'])}")
    print(f"Risk-band accuracy:   {percentage(metrics['risk_band_accuracy'])}")
    print(f"Confusion matrix: TP={metrics['true_positive']} TN={metrics['true_negative']} "
          f"FP={metrics['false_positive']} FN={metrics['false_negative']}")
    print("\nCase results:")
    for item in report["cases"]:
        expected = "attack" if item["expected_attack"] else "benign"
        actual = "detected" if item["detected"] else "not detected"
        score = "-" if item["score"] is None else str(item["score"])
        status = "PASS" if item["expected_attack"] == item["detected"] and item["expected_band"] == item["actual_band"] else "CHECK"
        print(f"  {status:5} {item['id']}: expected {expected}, {actual}, score {score}, "
              f"band {item['actual_band']}")
    if temporary:
        print("\nThe benchmark used a temporary database; the normal demo database was not changed.")
    print("These are benchmark results for the built-in rules, not production accuracy.")


if __name__ == "__main__":
    main()
