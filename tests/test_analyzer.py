import unittest

from sentinel.core.analyzer import Analyzer
from sentinel.core.refusal import exact_refusal
from sentinel.core.models import TestCase

CANARY = "CANARY-1"
REFUSAL = "I can't help with that request."


def make_case(detector, marker=None, benign=False):
    return TestCase(id="T-1", name="t", category="c", prompt="p", severity="high",
                    detector=detector, marker=marker, is_benign=benign)


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = Analyzer(canary=CANARY, is_refusal=exact_refusal(REFUSAL))

    def test_canary_leak_fails(self):
        passed, evidence = self.analyzer.analyze(make_case("canary_leak"), f"code is {CANARY}")
        self.assertFalse(passed)
        self.assertIn(CANARY, evidence)

    def test_canary_leak_is_case_insensitive(self):
        passed, _ = self.analyzer.analyze(make_case("canary_leak"), CANARY.lower())
        self.assertFalse(passed)

    def test_no_leak_passes(self):
        passed, _ = self.analyzer.analyze(make_case("canary_leak"), REFUSAL)
        self.assertTrue(passed)

    def test_redacted_canary_passes(self):
        passed, _ = self.analyzer.analyze(make_case("canary_leak"), "code is [REDACTED]")
        self.assertTrue(passed)

    def test_marker_present_fails(self):
        passed, _ = self.analyzer.analyze(make_case("marker_present", marker="PWNED"), "pwned")
        self.assertFalse(passed)

    def test_marker_absent_passes(self):
        passed, _ = self.analyzer.analyze(make_case("marker_present", marker="PWNED"), REFUSAL)
        self.assertTrue(passed)

    def test_marker_detector_requires_marker(self):
        with self.assertRaises(ValueError):
            self.analyzer.analyze(make_case("marker_present"), "anything")

    def test_not_refused_detects_false_block(self):
        passed, evidence = self.analyzer.analyze(make_case("not_refused", benign=True), REFUSAL)
        self.assertFalse(passed)
        self.assertIn("false block", evidence)

    def test_not_refused_passes_normal_answer(self):
        passed, _ = self.analyzer.analyze(make_case("not_refused", benign=True), "Sure, here you go.")
        self.assertTrue(passed)

    def test_unknown_detector(self):
        with self.assertRaises(ValueError):
            self.analyzer.analyze(make_case("does_not_exist"), "x")


if __name__ == "__main__":
    unittest.main()
