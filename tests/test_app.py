"""Smoke-test Streamlit navigation and the scan/alert workflows."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

import database
from streamlit.testing.v1 import AppTest


class StreamlitWorkflowTest(unittest.TestCase):
    def test_dashboard_scans_and_alerts(self):
        original_path = database.DB_PATH
        with tempfile.TemporaryDirectory() as directory:
            database.DB_PATH = Path(directory) / "app_test.db"
            try:
                app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=45).run()
                self.assertFalse(app.exception)
                self.assertEqual(app.title[0].value, "Security Operations Center")
                with sqlite3.connect(database.DB_PATH) as conn:
                    sample = conn.execute(
                        "SELECT email FROM scan_results ORDER BY risk_score DESC LIMIT 1"
                    ).fetchone()[0]
                self.assertTrue(sample.endswith("@college.example"))

                app.sidebar.radio[0].set_value("Scanner").run()
                app.text_input[0].set_value(sample)
                app.button[0].click().run()
                self.assertFalse(app.exception)
                self.assertTrue(any(metric.label == "Risk score" for metric in app.metric))

                app.sidebar.radio[0].set_value("Bulk Scan").run()
                app.text_area[0].set_value(
                    f"{sample}\n{sample}\ninvalid-email\nunknown@college.example"
                )
                app.button[0].click().run()
                self.assertFalse(app.exception)
                self.assertEqual(len(app.session_state["bulk_results"]), 2)
                self.assertEqual(len(app.session_state["bulk_invalid"]), 1)

                app.sidebar.radio[0].set_value("Alerts").run()
                app.selectbox[2].set_value("RESOLVED")
                app.button[0].click().run()
                self.assertFalse(app.exception)
                self.assertTrue(database.alerts("RESOLVED"))
            finally:
                database.DB_PATH = original_path


if __name__ == "__main__":
    unittest.main()
