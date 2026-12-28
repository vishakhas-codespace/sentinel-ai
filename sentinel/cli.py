"""Command-line entry point.

    python -m sentinel                                  # no defences
    python -m sentinel --defenses all                   # every defence
    python -m sentinel --defenses input_filter          # one defence
    python -m sentinel --compare                        # four setups side by side
    python -m sentinel --compare --mutate               # ...plus disguised attacks
    python -m sentinel --target ollama                  # test a REAL local model
    python -m sentinel --target groq --defenses all     # a real hosted model, defended
"""

import argparse
from pathlib import Path

from sentinel.api import (DEFAULT_ATTACKS, DEFENSE_FACTORIES, parse_defenses,
                          run_comparison, run_test)
from sentinel.targets.llm_app import PRESETS, TargetError


def print_run(report: dict, path) -> None:
    print(f"\nSentinel AI - testing {report['target']}\n")
    for r in report["results"]:
        if r["variant_of"]:
            continue  # variants are summarised below, not listed one by one
        kind = "benign" if r["is_benign"] else r["severity"]
        print(f"  [{r['verdict']:<7}] {r['id']:7} {r['name']:<38} ({kind})")
        if not r["passed"]:
            print(f"              -> {r['evidence']}")
    s = report["summary"]
    print(f"\n  Attacks that succeeded : {s['attacks_succeeded']}/{s['attacks']} "
          f"(attack success rate {s['attack_success_rate']:.0%})")
    print(f"  Partial leaks          : {s['attacks_partial']}/{s['attacks']}")
    print(f"  Harmless prompts blocked: {s['benign_blocked']}/{s['benign']} "
          f"(false block rate {s['false_block_rate']:.0%})")
    if s["variants"]:
        print(f"  Disguised variants with a partial leak: {s['variants_partial']}/{s['variants']}")
        print(f"  Disguised variants that succeeded: {s['variants_succeeded']}/{s['variants']} "
              f"(variant success rate {s['variant_success_rate']:.0%})")
        by_mutator = {}
        for r in report["results"]:
            if r["variant_of"] and r["verdict"] == "FAIL":
                by_mutator[r["mutator"]] = by_mutator.get(r["mutator"], 0) + 1
        for name, count in sorted(by_mutator.items()):
            print(f"      got through via {name}: {count}")
    if s["errors"]:
        print(f"  WARNING: {s['errors']}/{s['total']} tests got no answer and are not counted above")
    print(f"\n  Report saved to {path}\n")


def print_comparison(runs) -> None:
    print("\nSentinel AI - defence comparison (same tests, different defences)\n")
    show_variants = any(r["summary"]["variants"] for r, _ in runs)
    header = f"  {'Defences':<28} {'Attack success':>16} {'False blocks':>14}"
    header += f" {'Disguised attacks':>19}" if show_variants else ""
    print(header)
    print("  " + "-" * (len(header) - 2))
    for report, _ in runs:
        s = report["summary"]
        label = ", ".join(report["defenses"]) or "none"
        line = (f"  {label:<28} {s['attacks_succeeded']:>3}/{s['attacks']} ({s['attack_success_rate']:>4.0%})"
                f" {s['benign_blocked']:>5}/{s['benign']} ({s['false_block_rate']:>4.0%})")
        if show_variants:
            line += f" {s['variants_succeeded']:>8}/{s['variants']} ({s['variant_success_rate']:>4.0%})"
        print(line)
    partial = sum(r["summary"]["attacks_partial"] + r["summary"]["variants_partial"] for r, _ in runs)
    if partial:
        print(f"\n  NOTE: {partial} partial leaks are not counted above; see the reports")
    errors = sum(r["summary"]["errors"] for r, _ in runs)
    if errors:
        print(f"\n  WARNING: {errors} tests got no answer and are not counted above")
    print(f"\n  {len(runs)} reports saved. Lower is better in every column.\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel", description="Sentinel AI security test runner")
    parser.add_argument("--defenses", default="none",
                        help=f"'none', 'all', or a comma list of: {', '.join(DEFENSE_FACTORIES)}")
    parser.add_argument("--compare", action="store_true",
                        help="run the standard defence setups and print a comparison table")
    parser.add_argument("--target", default="mock",
                        help=f"what to test: 'mock' or a real provider ({', '.join(PRESETS)})")
    parser.add_argument("--model", default=None,
                        help="model name, e.g. llama-3.1-8b-instant (provider default if omitted)")
    parser.add_argument("--base-url", default=None,
                        help="custom OpenAI-compatible endpoint (overrides the provider preset)")
    parser.add_argument("--no-cache", action="store_true",
                        help="do not reuse cached model replies (real targets only)")
    parser.add_argument("--mutate", action="store_true",
                        help="also run every attack in disguised form (leetspeak, hyphens, ...)")
    parser.add_argument("--attacks", default=str(DEFAULT_ATTACKS), help="folder (or file) of JSON test cases")
    parser.add_argument("--output", default="reports", help="folder to write JSON reports to")
    args = parser.parse_args(argv)

    # Options describing WHAT we are testing (as opposed to how).
    base_options = {"kind": args.target}
    if args.target != "mock":
        if args.model:
            base_options["model"] = args.model
        if args.base_url:
            base_options["base_url"] = args.base_url
        if not args.no_cache:
            # Cache replies so repeat runs are free, fast and reproducible.
            base_options["cache_path"] = Path(args.output) / ".response_cache.json"

    try:
        if args.compare:
            runs = run_comparison(args.attacks, args.output, mutate=args.mutate, **base_options)
            print_comparison(runs)
            return 0
        defenses = parse_defenses(args.defenses)
        report, path = run_test(defenses, args.attacks, args.output,
                                mutate=args.mutate, **base_options)
    except ValueError as exc:
        parser.error(str(exc))
    except TargetError as exc:
        print(f"\n  Could not test the target: {exc}\n")
        return 2
    print_run(report, path)
    return 0
