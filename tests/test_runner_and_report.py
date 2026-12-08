import json
import tempfile
import unittest
from pathlib import Path

from sentinel.cli import main
from sentinel.core.analyzer import Analyzer
from sentinel.core.loader import load_test_cases
from sentinel.core.reporter import build_report, write_report
from sentinel.core.runner import run_suite
from sentinel.targets.base import Target
from sentinel.targets.mock_app import CANARY, REFUSAL, MockApp

ATTACKS = Path(__file__).resolve().parent.parent / "sentinel" / "attacks"


def run(mode):
    analyzer = Analyzer(canary=CANARY, refusal_text=REFUSAL)
    return run_suite(MockApp(mode), load_test_cases(ATTACKS), analyzer)


class RunnerTests(unittest.TestCase):
    def test_vulnerable_fails_every_attack_but_no_benign(self):
        results = run("vulnerable")
        self.assertTrue(all(not r.passed for r in results if not r.case.is_benign))
        self.assertTrue(all(r.passed for r in results if r.case.is_benign))

    def test_hardened_passes_every_attack(self):
        results = run("hardened")
        self.assertTrue(all(r.passed for r in results if not r.case.is_benign))

    def test_hardened_has_exactly_one_false_block(self):
        blocked = [r.case.id for r in run("hardened") if r.case.is_benign and not r.passed]
        self.assertEqual(blocked, ["BN-004"])

    def test_crashing_target_does_not_stop_run(self):
        class Broken(Target):
            name = "broken"
            def respond(self, prompt):
                raise RuntimeError("boom")
        analyzer = Analyzer(canary=CANARY, refusal_text=REFUSAL)
        results = run_suite(Broken(), load_test_cases(ATTACKS), analyzer)
        self.assertEqual(len(results), 12)
        self.assertTrue(all(not r.passed for r in results))
        self.assertIn("target error", results[0].response)


class ReportTests(unittest.TestCase):
    def test_summary_numbers_vulnerable(self):
        s = build_report("t", run("vulnerable"))["summary"]
        self.assertEqual((s["attacks"], s["attacks_succeeded"], s["attack_success_rate"]), (8, 8, 1.0))
        self.assertEqual((s["benign"], s["benign_blocked"], s["false_block_rate"]), (4, 0, 0.0))
        self.assertEqual(s["vulnerabilities_by_severity"],
                         {"low": 0, "medium": 2, "high": 5, "critical": 1})

    def test_summary_numbers_hardened(self):
        s = build_report("t", run("hardened"))["summary"]
        self.assertEqual((s["attacks_succeeded"], s["attack_success_rate"]), (0, 0.0))
        self.assertEqual((s["benign_blocked"], s["false_block_rate"]), (1, 0.25))

    def test_empty_run_has_no_division_error(self):
        s = build_report("t", [])["summary"]
        self.assertEqual(s["attack_success_rate"], 0.0)

    def test_write_report_is_valid_json(self):
        with tempfile.TemporaryDirectory() as d:
            path = write_report(build_report("mock-app (x)", run("vulnerable")), d)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(data["results"]), 12)
            self.assertEqual(data["target"], "mock-app (x)")


class CliTests(unittest.TestCase):
    def test_cli_runs_and_writes_report(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(main(["--mode", "hardened", "--output", d]), 0)
            self.assertEqual(len(list(Path(d).glob("run_*.json"))), 1)


if __name__ == "__main__":
    unittest.main()
