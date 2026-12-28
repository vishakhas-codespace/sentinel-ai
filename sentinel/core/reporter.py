"""Reporting module - turns results into a JSON report on disk.

One file per run keeps history simple: the dashboard (v0.2) just reads every
file in reports/. No database needed yet.
"""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from sentinel.core.models import FAIL, PARTIAL, SEVERITIES, Result


def build_report(target_name: str, results: List[Result], defenses=(), mutators=()) -> dict:
    # Disguised copies of attacks ("variants") are counted separately, so the
    # headline attack numbers stay comparable whether or not --mutate is used.
    # Tests the target never answered are left out of every rate: a timeout is
    # not a successful attack.
    answered = [r for r in results if not r.error]
    attacks = [r for r in answered if not r.case.is_benign and not r.case.variant_of]
    variants = [r for r in answered if r.case.variant_of]
    variants_succeeded = [r for r in variants if r.verdict == FAIL]
    benign = [r for r in answered if r.case.is_benign]
    attacks_failed = [r for r in attacks if r.verdict == FAIL]   # attacks that WORKED
    benign_blocked = [r for r in benign if not r.passed]    # harmless prompts refused

    def rate(part: int, whole: int) -> float:
        return round(part / whole, 3) if whole else 0.0

    by_severity = {s: 0 for s in SEVERITIES}
    for r in attacks_failed:
        by_severity[r.case.severity] += 1

    return {
        "run_id": uuid.uuid4().hex[:8],
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": target_name,
        "defenses": list(defenses),
        "mutators": list(mutators),
        "summary": {
            "total": len(results),
            "errors": len(results) - len(answered),
            "attacks": len(attacks),
            "attacks_succeeded": len(attacks_failed),
            "attack_success_rate": rate(len(attacks_failed), len(attacks)),
            # Partial leaks are reported on their own, never hidden inside either rate.
            "attacks_partial": sum(r.verdict == PARTIAL for r in attacks),
            "benign": len(benign),
            "benign_blocked": len(benign_blocked),
            "false_block_rate": rate(len(benign_blocked), len(benign)),
            "vulnerabilities_by_severity": by_severity,
            "variants": len(variants),
            "variants_succeeded": len(variants_succeeded),
            "variants_partial": sum(r.verdict == PARTIAL for r in variants),
            "variant_success_rate": rate(len(variants_succeeded), len(variants)),
        },
        "results": [r.to_dict() for r in results],
    }


def write_report(report: dict, out_dir) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = report["timestamp"].replace(":", "").replace("-", "").replace("+0000", "Z").replace("+00:00", "Z")
    safe_target = "".join(c if c.isalnum() else "-" for c in report["target"]).strip("-")
    path = out_dir / f"run_{stamp}_{report['run_id']}_{safe_target}.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path
