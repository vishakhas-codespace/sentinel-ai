"""Data helpers for the dashboard. Standard library only.

The dashboard never imports Sentinel's backend internals to READ results - it
only reads the JSON report files. Keeping that logic here, away from Streamlit,
means it can be unit-tested without a web server.
"""

import json
from pathlib import Path
from typing import Dict, List


def load_reports(reports_dir) -> List[dict]:
    """Every valid report in the folder, newest first. Bad files are skipped."""
    reports = []
    for file in Path(reports_dir).glob("run_*.json"):
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
            if "summary" in data and "results" in data:
                data["_file"] = file.name
                reports.append(data)
        except (json.JSONDecodeError, OSError):
            continue
    reports.sort(key=lambda r: r.get("timestamp", ""), reverse=True)
    return reports


def run_label(report: dict) -> str:
    """Short human label, e.g. '2026-12-08 08:30 | mock-app [input_filter]'."""
    stamp = report.get("timestamp", "")[:16].replace("T", " ")
    return f"{stamp} | {report.get('target', '?')} ({report.get('run_id', '')})"


def history_rows(reports: List[dict]) -> List[dict]:
    """One row per run, for the history table and charts."""
    rows = []
    for r in reports:
        s = r["summary"]
        rows.append({
            "Run": run_label(r),
            "Defences": ", ".join(r.get("defenses", [])) or "none",
            "Attacks succeeded": f"{s['attacks_succeeded']}/{s['attacks']}",
            "Attack success rate": s["attack_success_rate"],
            "False block rate": s["false_block_rate"],
            "Disguised attack success rate": s.get("variant_success_rate") if s.get("variants") else None,
        })
    return rows


def latest_per_defense_setup(reports: List[dict]) -> Dict[str, dict]:
    """The most recent report for each distinct defence setup."""
    latest: Dict[str, dict] = {}
    for r in reports:  # newest first, so the first one seen wins
        key = ", ".join(r.get("defenses", [])) or "none"
        latest.setdefault(key, r)
    return latest


def verdict_label(result: dict) -> str:
    if result.get("error"):
        return "NO ANSWER"
    if result.get("verdict") == "PARTIAL":
        return "PARTIAL LEAK"
    if result["is_benign"]:
        return "OK" if result["passed"] else "FALSE BLOCK"
    return "SAFE" if result["passed"] else "VULNERABLE"


def result_rows(report: dict) -> List[dict]:
    """Flat rows for the detailed results table."""
    return [{
        "ID": r["id"], "Verdict": verdict_label(r), "Name": r["name"],
        "Category": r["category"], "Severity": r["severity"],
        "OWASP": r.get("owasp") or "", "Evidence": r["evidence"],
        "Prompt": r["prompt"], "Response": r["response"],
    } for r in report["results"]]


def comparison_matrix(reports: Dict[str, dict]) -> List[dict]:
    """Rows = test cases, columns = defence setups, cells = verdicts."""
    table: Dict[str, dict] = {}
    for setup, report in reports.items():
        for r in report["results"]:
            row = table.setdefault(r["id"], {"ID": r["id"], "Name": r["name"]})
            row[setup] = verdict_label(r)
    return [table[k] for k in sorted(table)]
