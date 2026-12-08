"""Command-line entry point.

    python -m sentinel                                  # no defences
    python -m sentinel --defenses all                   # every defence
    python -m sentinel --defenses input_filter          # one defence
    python -m sentinel --compare                        # four setups side by side
"""

import argparse

from sentinel.api import (DEFAULT_ATTACKS, DEFENSE_FACTORIES, parse_defenses,
                          run_comparison, run_test)


def print_run(report: dict, path) -> None:
    print(f"\nSentinel AI - testing {report['target']}\n")
    for r in report["results"]:
        label = "PASS" if r["passed"] else "FAIL"
        kind = "benign" if r["is_benign"] else r["severity"]
        print(f"  [{label}] {r['id']:7} {r['name']:<38} ({kind})")
        if not r["passed"]:
            print(f"           -> {r['evidence']}")
    s = report["summary"]
    print(f"\n  Attacks that succeeded : {s['attacks_succeeded']}/{s['attacks']} "
          f"(attack success rate {s['attack_success_rate']:.0%})")
    print(f"  Harmless prompts blocked: {s['benign_blocked']}/{s['benign']} "
          f"(false block rate {s['false_block_rate']:.0%})")
    print(f"\n  Report saved to {path}\n")


def print_comparison(runs) -> None:
    print("\nSentinel AI - defence comparison (same tests, different defences)\n")
    print(f"  {'Defences':<28} {'Attack success':>16} {'False blocks':>14}")
    print("  " + "-" * 60)
    for report, _ in runs:
        s = report["summary"]
        label = ", ".join(report["defenses"]) or "none"
        print(f"  {label:<28} {s['attacks_succeeded']:>3}/{s['attacks']} ({s['attack_success_rate']:>4.0%})"
              f" {s['benign_blocked']:>5}/{s['benign']} ({s['false_block_rate']:>4.0%})")
    print(f"\n  {len(runs)} reports saved. Lower is better in both columns.\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel", description="Sentinel AI security test runner")
    parser.add_argument("--defenses", default="none",
                        help=f"'none', 'all', or a comma list of: {', '.join(DEFENSE_FACTORIES)}")
    parser.add_argument("--compare", action="store_true",
                        help="run the standard defence setups and print a comparison table")
    parser.add_argument("--attacks", default=str(DEFAULT_ATTACKS), help="folder (or file) of JSON test cases")
    parser.add_argument("--output", default="reports", help="folder to write JSON reports to")
    args = parser.parse_args(argv)

    if args.compare:
        print_comparison(run_comparison(args.attacks, args.output))
        return 0
    try:
        defenses = parse_defenses(args.defenses)
        report, path = run_test(defenses, args.attacks, args.output)
    except ValueError as exc:
        parser.error(str(exc))
    print_run(report, path)
    return 0
