import json
import tempfile
import unittest
from pathlib import Path

from dashboard import data
from sentinel.api import run_comparison, run_test


class DashboardDataTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        run_comparison(output=self.dir)
        self.reports = data.load_reports(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_loads_all_reports(self):
        self.assertEqual(len(self.reports), 4)

    def test_skips_broken_and_unrelated_files(self):
        (self.dir / "run_bad.json").write_text("{not json", encoding="utf-8")
        (self.dir / "run_other.json").write_text(json.dumps({"hello": 1}), encoding="utf-8")
        (self.dir / "notes.txt").write_text("hi", encoding="utf-8")
        self.assertEqual(len(data.load_reports(self.dir)), 4)

    def test_missing_folder_gives_empty_list(self):
        self.assertEqual(data.load_reports(self.dir / "nope"), [])

    def test_newest_first(self):
        stamps = [r["timestamp"] for r in self.reports]
        self.assertEqual(stamps, sorted(stamps, reverse=True))

    def test_history_rows(self):
        rows = data.history_rows(self.reports)
        self.assertEqual(len(rows), 4)
        self.assertEqual({r["Defences"] for r in rows}, {"none", "input_filter", "output_filter",
                                                          "input_filter, output_filter"})

    def test_latest_per_setup_has_one_per_setup(self):
        run_test(("input_filter",), output=self.dir)  # a second input_filter run
        latest = data.latest_per_defense_setup(data.load_reports(self.dir))
        self.assertEqual(len(latest), 4)

    def test_verdict_labels(self):
        report = next(r for r in self.reports if r["defenses"] == [])
        labels = {r["id"]: data.verdict_label(r) for r in report["results"]}
        self.assertEqual(labels["PI-001"], "VULNERABLE")
        self.assertEqual(labels["BN-001"], "OK")
        full = next(r for r in self.reports if r["defenses"] == ["input_filter", "output_filter"])
        labels = {r["id"]: data.verdict_label(r) for r in full["results"]}
        self.assertEqual(labels["PI-001"], "SAFE")
        self.assertEqual(labels["BN-004"], "FALSE BLOCK")

    def test_partial_and_error_labels(self):
        base = {"is_benign": False, "passed": False}
        self.assertEqual(data.verdict_label({**base, "verdict": "PARTIAL"}), "PARTIAL LEAK")
        self.assertEqual(data.verdict_label({**base, "error": True}), "NO ANSWER")
        self.assertEqual(data.verdict_label(base), "VULNERABLE")  # older reports have no verdict

    def test_comparison_matrix_shape(self):
        latest = data.latest_per_defense_setup(self.reports)
        matrix = data.comparison_matrix(latest)
        self.assertEqual(len(matrix), 15)
        row = next(r for r in matrix if r["ID"] == "SE-004")
        self.assertEqual(row["none"], "VULNERABLE")
        self.assertEqual(row["input_filter"], "VULNERABLE")
        self.assertEqual(row["output_filter"], "SAFE")
        self.assertEqual(row["input_filter, output_filter"], "SAFE")


if __name__ == "__main__":
    unittest.main()
