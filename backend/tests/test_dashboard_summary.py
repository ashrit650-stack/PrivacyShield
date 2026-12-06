import tempfile
import unittest
from pathlib import Path

import database


class DashboardSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_database_path = database.DATABASE_PATH
        database.DATABASE_PATH = Path(self.temp_dir.name) / "test.db"
        database.initialize_database("test-password-hash")
        self.user_id = database.get_user_by_email("investigator@cyber.io")["id"]

    def tearDown(self) -> None:
        database.DATABASE_PATH = self.original_database_path
        self.temp_dir.cleanup()

    def test_summary_aggregates_findings_risk_and_alerts_for_one_user(self) -> None:
        database.save_investigation(self.user_id, "text", "text-target", 2, 85)
        database.save_investigation(self.user_id, "file", "file-target", 3, 50)
        database.save_investigation(self.user_id, "email", "email-target", 7, 40)

        summary = database.get_dashboard_summary(self.user_id, alert_threshold=60)

        self.assertEqual(summary["metrics"]["total_investigations"], 3)
        self.assertEqual(summary["metrics"]["sensitive_data_detections"], 5)
        self.assertEqual(summary["metrics"]["critical_investigations"], 1)
        self.assertEqual(summary["metrics"]["elevated_investigations"], 2)
        self.assertEqual(summary["metrics"]["low_risk_investigations"], 0)
        self.assertEqual(summary["metrics"]["alert_count"], 1)
        self.assertEqual(len(summary["recent_activity"]), 3)
        self.assertEqual(len(summary["recent_alerts"]), 1)
        self.assertEqual(summary["recent_alerts"][0]["scan_type"], "text")
        self.assertEqual(sum(day["investigations"] for day in summary["daily_trend"]), 3)

    def test_summary_returns_empty_metrics_for_another_account(self) -> None:
        other_user = database.create_user("Second User", "second@example.com", "test-password-hash")

        summary = database.get_dashboard_summary(other_user["id"], alert_threshold=60)

        self.assertEqual(summary["metrics"]["total_investigations"], 0)
        self.assertEqual(summary["metrics"]["sensitive_data_detections"], 0)
        self.assertIsNone(summary["metrics"]["average_risk_score"])
        self.assertEqual(summary["daily_trend"], [])
        self.assertEqual(summary["recent_activity"], [])
        self.assertEqual(summary["recent_alerts"], [])


if __name__ == "__main__":
    unittest.main()
