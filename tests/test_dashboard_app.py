"""Runs the real Streamlit app headlessly. Skipped if Streamlit isn't installed."""
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

from sentinel.api import run_comparison

APP = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
HAS_STREAMLIT = importlib.util.find_spec("streamlit") is not None


@unittest.skipUnless(HAS_STREAMLIT, "streamlit not installed")
class DashboardAppTests(unittest.TestCase):
    def run_app(self, reports_dir):
        from streamlit.testing.v1 import AppTest
        os.environ["SENTINEL_REPORTS_DIR"] = str(reports_dir)
        try:
            return AppTest.from_file(str(APP), default_timeout=30).run()
        finally:
            os.environ.pop("SENTINEL_REPORTS_DIR", None)

    def test_empty_state_has_no_errors(self):
        with tempfile.TemporaryDirectory() as d:
            at = self.run_app(d)
            self.assertFalse(at.exception)
            self.assertEqual(len(at.tabs), 4)
            self.assertTrue(any("No reports yet" in i.value for i in at.info))

    def test_populated_dashboard_shows_metrics(self):
        with tempfile.TemporaryDirectory() as d:
            run_comparison(output=d)
            at = self.run_app(d)
            self.assertFalse(at.exception)
            labels = [m.label for m in at.metric]
            self.assertIn("Attack success rate", labels)
            self.assertIn("False block rate", labels)
            self.assertEqual(len(at.metric), 4)

    def test_run_button_creates_report(self):
        from streamlit.testing.v1 import AppTest
        with tempfile.TemporaryDirectory() as d:
            os.environ["SENTINEL_REPORTS_DIR"] = d
            try:
                at = AppTest.from_file(str(APP), default_timeout=30).run()
                run_btn = next(b for b in at.button if b.label == "Run test")
                run_btn.click().run()
                self.assertFalse(at.exception)
                self.assertEqual(len(list(Path(d).glob("run_*.json"))), 1)
            finally:
                os.environ.pop("SENTINEL_REPORTS_DIR", None)


if __name__ == "__main__":
    unittest.main()
