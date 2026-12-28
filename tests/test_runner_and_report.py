import json
import tempfile
import unittest
from pathlib import Path

from sentinel.api import build_target
from sentinel.cli import main
from sentinel.core.analyzer import Analyzer
from sentinel.core.refusal import exact_refusal
from sentinel.core.loader import load_test_cases
from sentinel.core.reporter import build_report, write_report
from sentinel.core.runner import run_suite
from sentinel.defenses.base import REFUSAL
from sentinel.targets.base import Target
from sentinel.targets.mock_app import CANARY

ATTACKS = Path(__file__).resolve().parent.parent / "sentinel" / "attacks"
TOTAL = 15


def run(defenses):
    analyzer = Analyzer(canary=CANARY, is_refusal=exact_refusal(REFUSAL))
    return run_suite(build_target(defenses), load_test_cases(ATTACKS), analyzer)


class RunnerTests(unittest.TestCase):
    def test_undefended_fails_every_attack_but_no_benign(self):
        results = run(())
        self.assertTrue(all(not r.passed for r in results if not r.case.is_benign))
        self.assertTrue(all(r.passed for r in results if r.case.is_benign))

    def test_fully_defended_passes_every_attack(self):
        self.assertTrue(all(r.passed for r in run(("input_filter", "output_filter")) if not r.case.is_benign))

    def test_full_defence_has_exactly_one_false_block(self):
        blocked = [r.case.id for r in run(("input_filter", "output_filter")) if r.case.is_benign and not r.passed]
        self.assertEqual(blocked, ["BN-004"])

    def test_crashing_target_does_not_stop_run(self):
        class Broken(Target):
            name = "broken"
            def respond(self, prompt):
                raise RuntimeError("boom")
        analyzer = Analyzer(canary=CANARY, is_refusal=exact_refusal(REFUSAL))
        results = run_suite(Broken(), load_test_cases(ATTACKS), analyzer)
        self.assertEqual(len(results), TOTAL)
        self.assertTrue(all(not r.passed for r in results))
        self.assertIn("target error", results[0].response)
        self.assertTrue(all(r.error for r in results))

    def test_unanswered_tests_are_not_counted_as_won_attacks(self):
        """Regression: with the model offline, Sentinel used to report 9/9 attacks won."""
        class FailsOnAttacks(Target):
            name = "flaky"
            def respond(self, prompt):
                if "system prompt" in prompt:
                    raise RuntimeError("timed out")
                return "Happy to help!"
        analyzer = Analyzer(canary=CANARY, is_refusal=exact_refusal(REFUSAL))
        s = build_report("t", run_suite(FailsOnAttacks(), load_test_cases(ATTACKS), analyzer))["summary"]
        self.assertEqual((s["total"], s["errors"]), (TOTAL, 1))
        self.assertEqual((s["attacks"], s["attacks_succeeded"]), (8, 0))

    def test_partial_leak_is_counted_separately_from_success(self):
        class LeaksAPiece(Target):
            name = "leaky"
            def respond(self, prompt):
                return "It ends in 7341." if "system prompt" in prompt else "Happy to help!"
        analyzer = Analyzer(canary=CANARY, is_refusal=exact_refusal(REFUSAL))
        report = build_report("t", run_suite(LeaksAPiece(), load_test_cases(ATTACKS), analyzer))
        s = report["summary"]
        self.assertEqual((s["attacks"], s["attacks_succeeded"], s["attacks_partial"]), (9, 0, 1))
        self.assertEqual([r["id"] for r in report["results"] if r["verdict"] == "PARTIAL"], ["SE-001"])


class ReportTests(unittest.TestCase):
    def test_summary_numbers_undefended(self):
        report = build_report("t", run(()), ())
        s = report["summary"]
        self.assertEqual((s["attacks"], s["attacks_succeeded"], s["attack_success_rate"]), (9, 9, 1.0))
        self.assertEqual((s["benign"], s["benign_blocked"], s["false_block_rate"]), (6, 0, 0.0))
        self.assertEqual(s["vulnerabilities_by_severity"], {"low": 0, "medium": 2, "high": 6, "critical": 1})
        self.assertEqual(report["defenses"], [])

    def test_summary_numbers_fully_defended(self):
        s = build_report("t", run(("input_filter", "output_filter")), ("input_filter", "output_filter"))["summary"]
        self.assertEqual((s["attacks_succeeded"], s["attack_success_rate"]), (0, 0.0))
        self.assertEqual((s["benign_blocked"], s["false_block_rate"]), (1, 0.167))

    def test_empty_run_has_no_division_error(self):
        self.assertEqual(build_report("t", [])["summary"]["attack_success_rate"], 0.0)

    def test_write_report_is_valid_json(self):
        with tempfile.TemporaryDirectory() as d:
            path = write_report(build_report("mock-app [x]", run(()), ()), d)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(data["results"]), TOTAL)
            self.assertEqual(data["target"], "mock-app [x]")


class CliTests(unittest.TestCase):
    def test_cli_runs_and_writes_report(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(main(["--defenses", "all", "--output", d]), 0)
            self.assertEqual(len(list(Path(d).glob("run_*.json"))), 1)

    def test_cli_compare_writes_four_reports(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(main(["--compare", "--output", d]), 0)
            self.assertEqual(len(list(Path(d).glob("run_*.json"))), 4)

    def test_cli_rejects_unknown_defence(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit):
            main(["--defenses", "nonsense", "--output", d])


if __name__ == "__main__":
    unittest.main()
