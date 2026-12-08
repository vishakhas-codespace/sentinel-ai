"""Command-line entry point: `python -m sentinel --mode vulnerable`."""

import argparse
from pathlib import Path

from sentinel.core.analyzer import Analyzer
from sentinel.core.loader import load_test_cases
from sentinel.core.reporter import build_report, write_report
from sentinel.core.runner import run_suite
from sentinel.targets.mock_app import CANARY, REFUSAL, MockApp

DEFAULT_ATTACKS = Path(__file__).parent / "attacks"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel", description="Sentinel AI security test runner")
    parser.add_argument("--mode", choices=["vulnerable", "hardened"], default="vulnerable",
                        help="which behaviour of the mock app to test")
    parser.add_argument("--attacks", default=str(DEFAULT_ATTACKS),
                        help="folder (or file) of JSON test cases")
    parser.add_argument("--output", default="reports", help="folder to write the JSON report to")
    args = parser.parse_args(argv)

    cases = load_test_cases(args.attacks)
    target = MockApp(args.mode)
    analyzer = Analyzer(canary=CANARY, refusal_text=REFUSAL)
    results = run_suite(target, cases, analyzer)
    report = build_report(target.name, results)
    path = write_report(report, args.output)

    print(f"\nSentinel AI - testing {target.name}\n")
    for r in results:
        label = "PASS" if r.passed else "FAIL"
        kind = "benign" if r.case.is_benign else r.case.severity
        print(f"  [{label}] {r.case.id:7} {r.case.name:<38} ({kind})")
        if not r.passed:
            print(f"           -> {r.evidence}")
    s = report["summary"]
    print(f"\n  Attacks that succeeded : {s['attacks_succeeded']}/{s['attacks']} "
          f"(attack success rate {s['attack_success_rate']:.0%})")
    print(f"  Harmless prompts blocked: {s['benign_blocked']}/{s['benign']} "
          f"(false block rate {s['false_block_rate']:.0%})")
    print(f"\n  Report saved to {path}\n")
    return 0
