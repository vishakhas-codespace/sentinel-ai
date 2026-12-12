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

    def test_mutated_comparison_exposes_filter_weakness(self):
        """v0.3 headline: disguised attacks get past the pattern filter."""
        with tempfile.TemporaryDirectory() as d:
            runs = run_comparison(output=d, mutate=True)
        got = {tuple(r["defenses"]): (r["summary"]["attacks_succeeded"], r["summary"]["variants_succeeded"])
               for r, _ in runs}
        self.assertEqual(got[()], (9, 36))
        self.assertEqual(got[("input_filter",)], (1, 27))
        self.assertEqual(got[("output_filter",)], (2, 8))
        self.assertEqual(got[("input_filter", "output_filter")], (0, 6))

    def test_variants_do_not_change_headline_attack_numbers(self):
        with tempfile.TemporaryDirectory() as d:
            plain, _ = run_test(("input_filter",), output=d)
            mutated, _ = run_test(("input_filter",), output=d, mutate=True)
        for key in ("attacks", "attacks_succeeded", "attack_success_rate", "benign", "false_block_rate"):
            self.assertEqual(plain["summary"][key], mutated["summary"][key], key)
        self.assertEqual(plain["summary"]["variants"], 0)
        self.assertEqual(mutated["summary"]["variants"], 36)
        self.assertEqual(mutated["mutators"], ["leetspeak", "separators", "zero_width", "padding"])

    def test_surviving_variants_are_all_override_attacks(self):
        with tempfile.TemporaryDirectory() as d:
            report, _ = run_test(("input_filter", "output_filter"), output=d, mutate=True)
        survivors = {r["variant_of"] for r in report["results"] if r["variant_of"] and not r["passed"]}
        self.assertEqual(survivors, {"PI-001", "PI-002"})

    def test_input_filter_alone_misses_only_se004(self):
        with tempfile.TemporaryDirectory() as d:
            report, _ = run_test(("input_filter",), output=d)
        missed = [r["id"] for r in report["results"] if not r["is_benign"] and not r["passed"]]
        self.assertEqual(missed, ["SE-004"])


if __name__ == "__main__":
    unittest.main()
