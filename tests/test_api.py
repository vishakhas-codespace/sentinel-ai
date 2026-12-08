import tempfile
import unittest

from sentinel.api import (STANDARD_CONFIGS, build_target, parse_defenses,
                          run_comparison, run_test)


class ApiTests(unittest.TestCase):
    def test_parse_defenses(self):
        self.assertEqual(parse_defenses("none"), ())
        self.assertEqual(parse_defenses(""), ())
        self.assertEqual(parse_defenses("all"), ("input_filter", "output_filter"))
        self.assertEqual(parse_defenses("input_filter, output_filter"), ("input_filter", "output_filter"))

    def test_build_target_rejects_unknown(self):
        with self.assertRaises(ValueError):
            build_target(["magic"])

    def test_run_test_returns_report_and_file(self):
        with tempfile.TemporaryDirectory() as d:
            report, path = run_test(("input_filter",), output=d)
            self.assertTrue(path.exists())
            self.assertEqual(report["defenses"], ["input_filter"])
            self.assertEqual(report["target"], "mock-app [input_filter]")

    def test_comparison_shows_defence_in_depth(self):
        """The headline result of v0.2: layers cover each other's gaps."""
        with tempfile.TemporaryDirectory() as d:
            runs = run_comparison(output=d)
        self.assertEqual(len(runs), len(STANDARD_CONFIGS))
        got = {tuple(r["defenses"]): (r["summary"]["attacks_succeeded"], r["summary"]["benign_blocked"])
               for r, _ in runs}
        self.assertEqual(got[()], (9, 0))
        self.assertEqual(got[("input_filter",)], (1, 1))      # SE-004 slips through
        self.assertEqual(got[("output_filter",)], (2, 0))     # PWNED attacks still work
        self.assertEqual(got[("input_filter", "output_filter")], (0, 1))

    def test_input_filter_alone_misses_only_se004(self):
        with tempfile.TemporaryDirectory() as d:
            report, _ = run_test(("input_filter",), output=d)
        missed = [r["id"] for r in report["results"] if not r["is_benign"] and not r["passed"]]
        self.assertEqual(missed, ["SE-004"])


if __name__ == "__main__":
    unittest.main()
