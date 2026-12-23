"""Core logic tests using temporary generated data, not the classroom database."""
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

import database
from alert_manager import list_alerts, update_alert
from leak_detector import scan_email, valid_email
from risk_engine import calculate_risk, recommended_action


def record(**kwargs):
    row = {
        "email_exposed": 1,
        "password_exposed": 0,
        "sensitive_data_exposed": 0,
        "breach_date": "2026-11-01",
    }
    row.update(kwargs)
    return row


class RiskTests(unittest.TestCase):
    def test_no_records(self):
        self.assertEqual(calculate_risk([])["score"], 0)
        self.assertEqual(calculate_risk([])["level"], "Low")

    def test_old_email_only_is_low(self):
        r = calculate_risk([record()], "2026-12-23")
        self.assertEqual((r["score"], r["level"]), (10, "Low"))

    def test_sensitive_only_with_email_is_medium(self):
        r = calculate_risk([record(sensitive_data_exposed=1)], "2026-12-23")
        self.assertEqual((r["score"], r["level"]), (30, "Medium"))

    def test_password_exposure_is_high(self):
        r = calculate_risk([record(password_exposed=1)], "2026-12-23")
        self.assertEqual((r["score"], r["level"]), (50, "High"))

    def test_all_factors_count_once(self):
        r = record(password_exposed=1, sensitive_data_exposed=1, breach_date="2026-12-01")
        risk = calculate_risk([r, r], "2026-12-23")
        self.assertEqual((risk["score"], risk["level"]), (100, "Critical"))
        self.assertEqual(len(risk["factors"]), 4)

    def test_recency_includes_30_days_not_31_or_future(self):
        for day, expected in [("2026-11-23", 40), ("2026-11-22", 10), ("2026-12-24", 10)]:
            with self.subTest(day=day):
                self.assertEqual(calculate_risk([record(breach_date=day)], "2026-12-23")["score"], expected)

    def test_invalid_date_does_not_raise(self):
        self.assertEqual(calculate_risk([record(breach_date="bad-date")], "2026-12-23")["score"], 10)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.previous = database.DB_PATH
        database.DB_PATH = Path(self.tmp.name) / "test.db"
        database.initialize()

    def tearDown(self):
        database.DB_PATH = self.previous
        self.tmp.cleanup()

    def test_email_validation(self):
        self.assertTrue(valid_email(" student@college.example "))
        self.assertFalse(valid_email("not-an-email"))

    def test_invalid_scan_does_not_write_history(self):
        with self.assertRaises(ValueError):
            scan_email("not-an-email")
        self.assertEqual(database.history(), [])

    def test_no_match_logs_low_without_alert(self):
        result = scan_email("student@college.example")
        self.assertEqual(result["risk_level"], "Low")
        self.assertIsNone(result["alert_id"])
        self.assertEqual(database.stats()["scans"], 1)
        self.assertEqual(database.stats()["open_alerts"], 0)

    def test_matched_scan_creates_and_updates_alert(self):
        email = "student@college.example"
        database.add_user(email)
        database.add_breach({
            "email": email, "breach_name": "Fictional Test",
            "breach_date": (date.today() - timedelta(days=1)).isoformat(),
            "password_exposed": 1, "sensitive_data_exposed": 1,
        })
        result = scan_email(" STUDENT@COLLEGE.EXAMPLE ")
        self.assertEqual(result["matching_breach_count"], 1)
        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["risk_level"], "Critical")
        self.assertEqual(result["recommended_action"], recommended_action("Critical"))
        self.assertEqual(database.stats()["matched_scans"], 1)
        self.assertEqual(len(list_alerts("OPEN")), 1)
        update_alert(result["alert_id"], "IN_PROGRESS")
        self.assertEqual(len(list_alerts("IN_PROGRESS")), 1)
        update_alert(result["alert_id"], "RESOLVED")
        self.assertEqual(database.stats()["open_alerts"], 0)
        self.assertEqual(len(list_alerts("RESOLVED")), 1)
        with self.assertRaises(ValueError):
            update_alert(result["alert_id"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
