import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

import database

from app import app

from database import initialize_database

from database_operations import get_security_statistics

from security_models import (
    AIThreatAnalysis,
    UnifiedSecurityReport
)


# ==================================================
# API TEST SUITE
# ==================================================

class TestSentinelAPI(unittest.TestCase):

    # ==============================================
    # INITIALIZE ISOLATED TEST ENVIRONMENT
    # ==============================================

    def setUp(self):

        # CREATE TEMPORARY DATABASE DIRECTORY

        self.temp_directory = tempfile.TemporaryDirectory()

        self.addCleanup(
            self.temp_directory.cleanup
        )

        directory = Path(
            self.temp_directory.name
        )

        database_path = directory / "test_api.db"

        # PATCH DATABASE DIRECTORY

        directory_patch = patch.object(
            database,
            "DATABASE_DIR",
            directory
        )

        directory_patch.start()

        self.addCleanup(
            directory_patch.stop
        )

        # PATCH DATABASE PATH

        path_patch = patch.object(
            database,
            "DATABASE_PATH",
            database_path
        )

        path_patch.start()

        self.addCleanup(
            path_patch.stop
        )

        # INITIALIZE TEMPORARY DATABASE

        initialize_database()

        # CONFIGURE FLASK TESTING

        config_patch = patch.dict(
            app.config,
            {"TESTING": True}
        )

        config_patch.start()

        self.addCleanup(
            config_patch.stop
        )

        self.client = app.test_client()

        # SAMPLE SECURITY RECORD

        self.valid_record = {

            "username": "admin",

            "failed_attempts": 10,

            "threat_level": "High"

        }

        # MOCK AI ANALYSIS

        self.mock_analysis = AIThreatAnalysis(

            attack_type="Suspected Brute Force",

            risk_level="High",

            explanation=(
                "Suspicious authentication activity."
            ),

            recommendation=(
                "Investigate authentication logs."
            ),

            retrieved_sources=[
                "brute_force.txt"
            ]

        )

        # MOCK UNIFIED SECURITY REPORT

        self.mock_report = UnifiedSecurityReport(

            **self.valid_record,

            ai_analysis=self.mock_analysis,

            escalation_required=True

        )

        # MOCK SUCCESSFUL AGENT STATE

        self.success_state = {

            "status": "completed",

            "unified_report": self.mock_report

        }


    # ==============================================
    # TEST 1 — ROOT ENDPOINT
    # ==============================================

    def test_home(self):

        response = self.client.get("/")

        self.assertEqual(
            response.status_code,
            200
        )

        self.assertEqual(

            response.get_json()["application"],

            "SentinelAI"

        )


    # ==============================================
    # TEST 2 — HEALTH ENDPOINT
    # ==============================================

    def test_health(self):

        response = self.client.get("/health")

        self.assertEqual(
            response.status_code,
            200
        )

        self.assertEqual(

            response.get_json()["status"],

            "healthy"

        )


    # ==============================================
    # TEST 3 — SUCCESSFUL ANALYSIS
    # ==============================================

    @patch("app.run_security_agent")
    def test_successful_analysis(self, mock_agent):

        mock_agent.return_value = self.success_state

        response = self.client.post(

            "/api/analyze",

            json=self.valid_record

        )

        data = response.get_json()

        self.assertEqual(
            response.status_code,
            200
        )

        self.assertEqual(
            data["status"],
            "success"
        )

        self.assertTrue(

            data["report"]["escalation_required"]

        )

        # VERIFY DATABASE METADATA

        self.assertIn(
            "id",
            data["report"]
        )

        self.assertIn(
            "created_at",
            data["report"]
        )

        # VERIFY DATABASE PERSISTENCE

        statistics = get_security_statistics()

        self.assertEqual(

            statistics["total_reports"],

            1

        )

        self.assertEqual(

            statistics["total_failed_attempts"],

            10

        )

        mock_agent.assert_called_once_with(
            self.valid_record
        )


    # ==============================================
    # TEST 4 — INVALID SECURITY RECORD
    # ==============================================

    def test_invalid_record(self):

        response = self.client.post(

            "/api/analyze",

            json={

                **self.valid_record,

                "failed_attempts": -5

            }

        )

        self.assertEqual(
            response.status_code,
            400
        )

        self.assertEqual(

            response.get_json()["status"],

            "rejected"

        )

        self.assertEqual(

            get_security_statistics()["total_reports"],

            0

        )


    # ==============================================
    # TEST 5 — EMPTY JSON
    # ==============================================

    def test_empty_json(self):

        response = self.client.post(

            "/api/analyze",

            json={}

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
    # TEST 6 — INVALID CONTENT TYPE
    # ==============================================

    def test_invalid_content_type(self):

        response = self.client.post(

            "/api/analyze",

            data="Invalid request",

            content_type="text/plain"

        )

        self.assertEqual(
            response.status_code,
            415
        )

        self.assertEqual(

            get_security_statistics()["total_reports"],

            0

        )


    # ==============================================
    # TEST 7 — MALFORMED JSON
    # ==============================================

    def test_malformed_json(self):

        response = self.client.post(

            "/api/analyze",

            data='{"username":',

            content_type="application/json"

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
    # TEST 8 — WORKFLOW FAILURE
    # ==============================================

    @patch("app.run_security_agent")
    def test_workflow_failure(self, mock_agent):

        mock_agent.return_value = {

            "status": "failed",

            "error": "Simulated failure"

        }

        response = self.client.post(

            "/api/analyze",

            json=self.valid_record

        )

        self.assertEqual(
            response.status_code,
            500
        )

        self.assertEqual(

            response.get_json()["status"],

            "failed"

        )

        self.assertEqual(

            get_security_statistics()["total_reports"],

            0

        )


    # ==============================================
    # TEST 9 — BATCH ANALYSIS
    # ==============================================

    @patch("app.run_security_agent")
    def test_batch_analysis(self, mock_agent):

        mock_agent.side_effect = [

            self.success_state,

            {

                "status": "rejected",

                "error": "Invalid security record"

            },

            {

                "status": "failed",

                "error": "Simulated failure"

            }

        ]

        response = self.client.post(

            "/api/analyze/batch",

            json={

                "records": [

                    self.valid_record,

                    {

                        **self.valid_record,

                        "failed_attempts": -5

                    },

                    {

                        **self.valid_record,

                        "username": "Alice"

                    }

                ]

            }

        )

        data = response.get_json()

        self.assertEqual(
            response.status_code,
            200
        )

        self.assertEqual(

            data["status"],

            "partial_success"

        )

        self.assertEqual(

            data["summary"]["successful"],

            1

        )

        self.assertEqual(

            data["summary"]["rejected"],

            1

        )

        self.assertEqual(

            data["summary"]["failed"],

            1

        )

        self.assertEqual(

            data["summary"]["total_records"],

            3

        )

        self.assertEqual(

            len(data["reports"]),

            1

        )

        self.assertIn(

            "id",

            data["reports"][0]

        )

        self.assertIn(

            "created_at",

            data["reports"][0]

        )

        # VERIFY ONLY SUCCESSFUL REPORT IS STORED

        self.assertEqual(

            get_security_statistics()["total_reports"],

            1

        )

        self.assertEqual(
            mock_agent.call_count,
            3
        )


    # ==============================================
    # TEST 10 — EMPTY BATCH
    # ==============================================

    def test_empty_batch(self):

        response = self.client.post(

            "/api/analyze/batch",

            json={"records": []}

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
    # TEST 11 — BATCH SIZE LIMIT
    # ==============================================

    def test_batch_size_limit(self):

        response = self.client.post(

            "/api/analyze/batch",

            json={

                "records": [self.valid_record] * 21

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
    # TEST 12 — ENDPOINT NOT FOUND
    # ==============================================

    def test_endpoint_not_found(self):

        response = self.client.get(

            "/invalid-endpoint"

        )

        self.assertEqual(
            response.status_code,
            404
        )

        self.assertTrue(
            response.is_json
        )


    # ==============================================
    # TEST 13 — METHOD NOT ALLOWED
    # ==============================================

    def test_method_not_allowed(self):

        response = self.client.get(

            "/api/analyze"

        )

        self.assertEqual(
            response.status_code,
            405
        )

        self.assertTrue(
            response.is_json
        )


    # ==============================================
    # TEST 14 — REQUEST SIZE LIMIT
    # ==============================================

    def test_request_size_limit(self):

        response = self.client.post(

            "/api/analyze",

            json={

                "username": "a" * (1024 * 1024 + 1),

                "failed_attempts": 10,

                "threat_level": "High"

            }

        )

        self.assertEqual(
            response.status_code,
            413
        )

        self.assertTrue(
            response.is_json
        )

        self.assertEqual(

            get_security_statistics()["total_reports"],

            0

        )


# ==================================================
# EXECUTE ALL API TESTS
# ==================================================

if __name__ == "__main__":

    unittest.main(verbosity=2)