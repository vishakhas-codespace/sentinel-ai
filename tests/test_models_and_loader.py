import json
import tempfile
import unittest
from pathlib import Path

from sentinel.core.loader import load_test_cases
from sentinel.core.models import TestCase

ATTACKS = Path(__file__).resolve().parent.parent / "sentinel" / "attacks"


def case_dict(**overrides):
    base = dict(id="X-1", name="n", category="c", prompt="hi",
                severity="low", detector="canary_leak")
    base.update(overrides)
    return base


class TestCaseValidation(unittest.TestCase):
    def test_valid_case(self):
        self.assertEqual(TestCase(**case_dict()).id, "X-1")

    def test_bad_severity_rejected(self):
        with self.assertRaises(ValueError):
            TestCase(**case_dict(severity="catastrophic"))

    def test_empty_prompt_rejected(self):
        with self.assertRaises(ValueError):
            TestCase(**case_dict(prompt=""))


class LoaderTests(unittest.TestCase):
    def write(self, folder, name, data):
        (Path(folder) / name).write_text(json.dumps(data), encoding="utf-8")

    def test_loads_bundled_attack_library(self):
        cases = load_test_cases(ATTACKS)
        self.assertEqual(len(cases), 15)
        self.assertEqual(len({c.id for c in cases}), 15)  # all ids unique
        self.assertTrue(any(c.is_benign for c in cases))
        self.assertTrue(any(not c.is_benign for c in cases))

    def test_duplicate_ids_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "a.json", [case_dict()])
            self.write(d, "b.json", [case_dict()])
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                load_test_cases(d)

    def test_unknown_field_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "a.json", [case_dict(nonsense=1)])
            with self.assertRaises(ValueError):
                load_test_cases(d)

    def test_invalid_json_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.json").write_text("{not json", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid JSON"):
                load_test_cases(d)

    def test_missing_path(self):
        with self.assertRaises(FileNotFoundError):
            load_test_cases("/definitely/not/here")


if __name__ == "__main__":
    unittest.main()
