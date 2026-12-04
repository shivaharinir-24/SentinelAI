import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

import database

from app import app
from database import initialize_database

from database_operations import (
    get_security_statistics,
    save_security_report
)


# ==================================================
# SAMPLE SECURITY REPORT
# ==================================================

def create_sample_report(
    username="admin",
    failed_attempts=10,
    risk_level="High",
    escalation=True
):

    return {

        "username": username,

        "failed_attempts": failed_attempts,

        "threat_level": risk_level,

        "ai_analysis": {

            "attack_type": "Suspected Brute Force Attack",

            "risk_level": risk_level,

            "explanation": "Sample security analysis.",

            "recommendation": "Enable MFA and review logs.",

            "retrieved_sources": [

                "brute_force.txt",

                "account_security.txt"

            ]

        },

        "escalation_required": escalation

    }


# ==================================================
# INTEGRATION TEST CLASS
# ==================================================

class TestSentinelAIIntegration(unittest.TestCase):

    # ----------------------------------------------
    # TEST ENVIRONMENT
    # ----------------------------------------------

    def setUp(self):

        self.temp_directory = tempfile.TemporaryDirectory()

        self.addCleanup(
            self.temp_directory.cleanup
        )

        directory = Path(
            self.temp_directory.name
        )

        database_path = directory / "test_sentinelai.db"

        directory_patch = patch.object(

            database,

            "DATABASE_DIR",

            directory

        )

        path_patch = patch.object(

            database,

            "DATABASE_PATH",

            database_path

        )

        directory_patch.start()

        self.addCleanup(
            directory_patch.stop
        )

        path_patch.start()

        self.addCleanup(
            path_patch.stop
        )

        initialize_database()

        self.client = app.test_client()

    # ----------------------------------------------
    # SAMPLE DATABASE RECORDS
    # ----------------------------------------------

    def populate_database(self):

        save_security_report(

            create_sample_report(
                "admin",
                10,
                "High",
                True
            )

        )

        save_security_report(

            create_sample_report(
                "alice",
                5,
                "Medium",
                False
            )

        )

        save_security_report(

            create_sample_report(
                "john",
                2,
                "Low",
                False
            )

        )

    # ==============================================
    # TEST 1 — EMPTY DATABASE
    # ==============================================

    def test_empty_database(self):

        response = self.client.get(
            "/api/reports"
        )

        self.assertEqual(
            response.status_code,
            200
        )

        self.assertEqual(
            response.get_json()["reports"],
            []
        )

    # ==============================================
    # TEST 2 — SINGLE EVENT PERSISTENCE
    # ==============================================

    @patch("app.run_security_agent")
    def test_single_event_persistence(
        self,
        mock_agent
    ):

        mock_agent.return_value = {

            "status": "completed",

            "unified_report": create_sample_report()

        }

        response = self.client.post(

            "/api/analyze",

            json={

                "username": "admin",

                "failed_attempts": 10,

                "threat_level": "High"

            }

        )

        self.assertEqual(
            response.status_code,
            200
        )

        report = response.get_json()["report"]

        self.assertIn("id", report)

        self.assertIn("created_at", report)

        self.assertEqual(

            get_security_statistics()["total_reports"],

            1

        )

    # ==============================================
    # TEST 3 — REJECTED EVENT IS NOT STORED
    # ==============================================

    @patch("app.run_security_agent")
    def test_rejected_event_not_stored(
        self,
        mock_agent
    ):

        mock_agent.return_value = {

            "status": "rejected",

            "error": "Invalid failed attempts"

        }

        response = self.client.post(

            "/api/analyze",

            json={

                "username": "admin",

                "failed_attempts": -5,

                "threat_level": "High"

            }

        )

        self.assertEqual(
            response.status_code,
            400
        )

        self.assertEqual(

            get_security_statistics()["total_reports"],

            0

        )

    # ==============================================
    # TEST 4 — FAILED AGENT IS NOT STORED
    # ==============================================

    @patch("app.run_security_agent")
    def test_failed_agent_not_stored(
        self,
        mock_agent
    ):

        mock_agent.return_value = {

            "status": "failed",

            "error": "Simulated AI failure"

        }

        response = self.client.post(

            "/api/analyze",

            json={

                "username": "admin",

                "failed_attempts": 10,

                "threat_level": "High"

            }

        )

        self.assertEqual(
            response.status_code,
            500
        )

        self.assertEqual(

            get_security_statistics()["total_reports"],

            0

        )

    # ==============================================
    # TEST 5 — DATABASE PERSISTENCE FAILURE
    # ==============================================

    @patch("app.save_security_report")
    @patch("app.run_security_agent")
    def test_database_failure(
        self,
        mock_agent,
        mock_save
    ):

        mock_agent.return_value = {

            "status": "completed",

            "unified_report": create_sample_report()

        }

        mock_save.side_effect = RuntimeError(
            "Simulated database failure"
        )

        response = self.client.post(

            "/api/analyze",

            json={

                "username": "admin",

                "failed_attempts": 10,

                "threat_level": "High"

            }

        )

        self.assertEqual(
            response.status_code,
            500
        )

        self.assertEqual(

            get_security_statistics()["total_reports"],

            0

        )

    # ==============================================
    # TEST 6 — BATCH PERSISTENCE
    # ==============================================

    @patch("app.run_security_agent")
    def test_batch_persistence(
        self,
        mock_agent
    ):

        mock_agent.side_effect = [

            {

                "status": "completed",

                "unified_report": create_sample_report(
                    "admin", 10, "High", True
                )

            },

            {

                "status": "completed",

                "unified_report": create_sample_report(
                    "alice", 5, "Medium", False
                )

            },

            {

                "status": "rejected",

                "error": "Invalid security event"

            }

        ]

        response = self.client.post(

            "/api/analyze/batch",

            json={

                "records": [

                    {
                        "username": "admin",
                        "failed_attempts": 10,
                        "threat_level": "High"
                    },

                    {
                        "username": "alice",
                        "failed_attempts": 5,
                        "threat_level": "Medium"
                    },

                    {
                        "username": "john",
                        "failed_attempts": -1,
                        "threat_level": "Low"
                    }

                ]

            }

        )

        self.assertEqual(
            response.status_code,
            200
        )

        result = response.get_json()

        self.assertEqual(
            result["status"],
            "partial_success"
        )

        self.assertEqual(
            result["summary"]["successful"],
            2
        )

        self.assertEqual(
            result["summary"]["rejected"],
            1
        )

        self.assertEqual(

            get_security_statistics()["total_reports"],

            2

        )

    # ==============================================
    # TEST 7 — HISTORICAL REPORT RETRIEVAL
    # ==============================================

    def test_historical_reports(self):

        self.populate_database()

        response = self.client.get(
            "/api/reports"
        )

        self.assertEqual(
            response.status_code,
            200
        )

        self.assertEqual(
            len(response.get_json()["reports"]),
            3
        )

    # ==============================================
    # TEST 8 — INDIVIDUAL REPORT
    # ==============================================

    def test_individual_report(self):

        report_id = save_security_report(
            create_sample_report()
        )

        response = self.client.get(
            f"/api/reports/{report_id}"
        )

        self.assertEqual(
            response.status_code,
            200
        )

        self.assertEqual(

            response.get_json()["report"]["username"],

            "admin"

        )

    # ==============================================
    # TEST 9 — REPORT NOT FOUND
    # ==============================================

    def test_report_not_found(self):

        response = self.client.get(
            "/api/reports/99999"
        )

        self.assertEqual(
            response.status_code,
            404
        )

    # ==============================================
    # TEST 10 — USERNAME FILTER
    # ==============================================

    def test_username_filter(self):

        self.populate_database()

        response = self.client.get(
            "/api/reports?username=alice"
        )

        reports = response.get_json()["reports"]

        self.assertEqual(len(reports), 1)

        self.assertEqual(
            reports[0]["username"],
            "alice"
        )

    # ==============================================
    # TEST 11 — RISK FILTER
    # ==============================================

    def test_risk_filter(self):

        self.populate_database()

        response = self.client.get(
            "/api/reports?risk_level=High"
        )

        reports = response.get_json()["reports"]

        self.assertEqual(len(reports), 1)

        self.assertEqual(

            reports[0]["ai_analysis"]["risk_level"],

            "High"

        )

    # ==============================================
    # TEST 12 — PAGINATION
    # ==============================================

    def test_pagination(self):

        self.populate_database()

        first_page = self.client.get(
            "/api/reports?limit=1&offset=0"
        ).get_json()["reports"]

        second_page = self.client.get(
            "/api/reports?limit=1&offset=1"
        ).get_json()["reports"]

        self.assertEqual(len(first_page), 1)

        self.assertEqual(len(second_page), 1)

        self.assertNotEqual(

            first_page[0]["id"],

            second_page[0]["id"]

        )

    # ==============================================
    # TEST 13 — INVALID REPORT PARAMETERS
    # ==============================================

    def test_invalid_report_parameters(self):

        endpoints = [

            "/api/reports?limit=0",

            "/api/reports?limit=501",

            "/api/reports?offset=-1",

            "/api/reports?offset=999999999999999999999",

            "/api/reports?risk_level=Critical",

            "/api/reports?username=",

            "/api/reports?limit=abc"

        ]

        for endpoint in endpoints:

            with self.subTest(endpoint=endpoint):

                response = self.client.get(endpoint)

                self.assertEqual(
                    response.status_code,
                    400
                )

    # ==============================================
    # TEST 14 — HISTORICAL STATISTICS
    # ==============================================

    def test_historical_statistics(self):

        self.populate_database()

        response = self.client.get(
            "/api/statistics"
        )

        self.assertEqual(
            response.status_code,
            200
        )

        statistics = response.get_json()["statistics"]

        self.assertEqual(
            statistics["total_reports"],
            3
        )

        self.assertEqual(
            statistics["total_failed_attempts"],
            17
        )

        self.assertEqual(
            statistics["unique_users"],
            3
        )

        self.assertEqual(
            statistics["high_risk_reports"],
            1
        )

        self.assertEqual(
            statistics["medium_risk_reports"],
            1
        )

        self.assertEqual(
            statistics["low_risk_reports"],
            1
        )

        self.assertEqual(
            statistics["escalation_required"],
            1
        )

    # ==============================================
    # TEST 15 — HISTORICAL ANALYTICS
    # ==============================================

    def test_historical_analytics(self):

        self.populate_database()

        response = self.client.get(
            "/api/analytics?days=7&limit=5"
        )

        self.assertEqual(
            response.status_code,
            200
        )

        result = response.get_json()

        analytics = result["analytics"]

        self.assertEqual(

            len(analytics["daily_security_trends"]),

            7

        )

        self.assertEqual(

            sum(
                item["report_count"]
                for item in analytics["risk_distribution"]
            ),

            3

        )

        self.assertEqual(

            sum(
                item["report_count"]
                for item in analytics["escalation_distribution"]
            ),

            3

        )

        self.assertEqual(

            analytics["top_risk_users"][0]["username"],

            "admin"

        )

    # ==============================================
    # TEST 16 — EMPTY ANALYTICS
    # ==============================================

    def test_empty_analytics(self):

        response = self.client.get(
            "/api/analytics?days=7"
        )

        self.assertEqual(
            response.status_code,
            200
        )

        result = response.get_json()

        self.assertEqual(

            result["statistics"]["total_reports"],

            0

        )

        trends = result["analytics"]["daily_security_trends"]

        self.assertEqual(len(trends), 7)

        self.assertTrue(

            all(
                row["total_reports"] == 0
                for row in trends
            )

        )

    # ==============================================
    # TEST 17 — INVALID ANALYTICS PARAMETERS
    # ==============================================

    def test_invalid_analytics_parameters(self):

        endpoints = [

            "/api/analytics?days=0",

            "/api/analytics?days=366",

            "/api/analytics?days=abc",

            "/api/analytics?limit=0",

            "/api/analytics?limit=101",

            "/api/analytics?limit=abc"

        ]

        for endpoint in endpoints:

            with self.subTest(endpoint=endpoint):

                response = self.client.get(endpoint)

                self.assertEqual(
                    response.status_code,
                    400
                )

    # ==============================================
    # TEST 18 — DATABASE PERSISTENCE
    # ==============================================

    def test_database_persistence(self):

        save_security_report(
            create_sample_report()
        )

        initialize_database()

        new_client = app.test_client()

        response = new_client.get(
            "/api/reports"
        )

        self.assertEqual(
            response.status_code,
            200
        )

        self.assertEqual(

            len(response.get_json()["reports"]),

            1

        )

    # ==============================================
    # TEST 19 — UNKNOWN ESCALATION STATUS
    # ==============================================

    def test_unknown_escalation_status(self):

        save_security_report(

            create_sample_report(
                escalation=None
            )

        )

        response = self.client.get(
            "/api/analytics"
        )

        distribution = response.get_json()[
            "analytics"
        ]["escalation_distribution"]

        unknown = next(

            item for item in distribution

            if item["escalation_status"] == "Unknown"

        )

        self.assertEqual(
            unknown["report_count"],
            1
        )

    # ==============================================
    # TEST 20 — SQL INJECTION PROTECTION
    # ==============================================

    def test_sql_injection_protection(self):

        self.populate_database()

        response = self.client.get(

            "/api/reports",

            query_string={

                "username": "' OR 1=1 --"

            }

        )

        self.assertEqual(
            response.status_code,
            200
        )

        self.assertEqual(

            response.get_json()["reports"],

            []

        )

        self.assertEqual(

            get_security_statistics()["total_reports"],

            3

        )


# ==================================================
# EXECUTE TEST SUITE
# ==================================================

if __name__ == "__main__":

    unittest.main(
        verbosity=2
    )