import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch
from pydantic import ValidationError

import database

from database import initialize_database

from database_operations import (
    save_security_report,
    get_security_report,
    get_all_security_reports,
    get_security_statistics,
    delete_security_report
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
# DATABASE TEST CLASS
# ==================================================

class TestDatabaseOperations(unittest.TestCase):

    # ----------------------------------------------
    # TEST SETUP
    # ----------------------------------------------

    def setUp(self):

        temporary_directory = tempfile.TemporaryDirectory()

        self.addCleanup(
            temporary_directory.cleanup
        )

        database_directory = Path(
            temporary_directory.name
        )

        database_path = (
            database_directory / "test_sentinelai.db"
        )

        directory_patch = patch.object(
            database,
            "DATABASE_DIR",
            database_directory
        )

        directory_patch.start()

        self.addCleanup(directory_patch.stop)

        path_patch = patch.object(
            database,
            "DATABASE_PATH",
            database_path
        )

        path_patch.start()

        self.addCleanup(path_patch.stop)

        initialize_database()


    # ----------------------------------------------
    # TEST 1 — DATABASE INITIALIZATION
    # ----------------------------------------------

    def test_database_initialization(self):

        information = database.get_database_information()

        self.assertTrue(
            information["database_exists"]
        )

        self.assertIn(
            "security_reports",
            information["tables"]
        )

        self.assertEqual(
            information["total_reports"],
            0
        )


    # ----------------------------------------------
    # TEST 2 — INSERT REPORT
    # ----------------------------------------------

    def test_insert_report(self):

        report_id = save_security_report(
            create_sample_report()
        )

        self.assertIsInstance(
            report_id,
            int
        )

        self.assertGreater(
            report_id,
            0
        )


    # ----------------------------------------------
    # TEST 3 — RETRIEVE REPORT
    # ----------------------------------------------

    def test_retrieve_report(self):

        report_id = save_security_report(
            create_sample_report()
        )

        report = get_security_report(report_id)

        self.assertIsNotNone(report)

        self.assertEqual(
            report["username"],
            "admin"
        )

        self.assertEqual(
            report["failed_attempts"],
            10
        )

        self.assertEqual(
            report["ai_analysis"]["risk_level"],
            "High"
        )

        self.assertTrue(
            report["escalation_required"]
        )

        self.assertEqual(
            report["ai_analysis"]["retrieved_sources"],
            [
                "brute_force.txt",
                "account_security.txt"
            ]
        )

        self.assertTrue(report["created_at"])


    # ----------------------------------------------
    # TEST 4 — MULTIPLE REPORTS
    # ----------------------------------------------

    def test_multiple_reports(self):

        first_id = save_security_report(
            create_sample_report("admin")
        )

        second_id = save_security_report(
            create_sample_report(
                "alice",
                5,
                "Medium",
                False
            )
        )

        reports = get_all_security_reports()

        self.assertEqual(
            len(reports),
            2
        )

        self.assertNotEqual(
            first_id,
            second_id
        )


    # ----------------------------------------------
    # TEST 5 — RISK FILTERING
    # ----------------------------------------------

    def test_risk_filtering(self):

        save_security_report(
            create_sample_report(
                "admin", 10, "High", True
            )
        )

        save_security_report(
            create_sample_report(
                "john", 2, "Low", False
            )
        )

        reports = get_all_security_reports(
            risk_level="High"
        )

        self.assertEqual(
            len(reports),
            1
        )

        self.assertEqual(
            reports[0]["username"],
            "admin"
        )


    # ----------------------------------------------
    # TEST 6 — USERNAME FILTERING
    # ----------------------------------------------

    def test_username_filtering(self):

        save_security_report(
            create_sample_report("admin")
        )

        save_security_report(
            create_sample_report("alice")
        )

        reports = get_all_security_reports(
            username="alice"
        )

        self.assertEqual(
            len(reports),
            1
        )

        self.assertEqual(
            reports[0]["username"],
            "alice"
        )


    # ----------------------------------------------
    # TEST 7 — PAGINATION
    # ----------------------------------------------

    def test_pagination(self):

        for index in range(5):

            save_security_report(
                create_sample_report(
                    username=f"user_{index}"
                )
            )

        first_page = get_all_security_reports(
            limit=2,
            offset=0
        )

        second_page = get_all_security_reports(
            limit=2,
            offset=2
        )

        self.assertEqual(
            len(first_page),
            2
        )

        self.assertEqual(
            len(second_page),
            2
        )

        first_ids = {
            report["id"]
            for report in first_page
        }

        second_ids = {
            report["id"]
            for report in second_page
        }

        self.assertTrue(
            first_ids.isdisjoint(second_ids)
        )


    # ----------------------------------------------
    # TEST 8 — HISTORICAL STATISTICS
    # ----------------------------------------------

    def test_security_statistics(self):

        save_security_report(
            create_sample_report(
                "admin", 10, "High", True
            )
        )

        save_security_report(
            create_sample_report(
                "alice", 5, "Medium", False
            )
        )

        save_security_report(
            create_sample_report(
                "john", 2, "Low", False
            )
        )

        statistics = get_security_statistics()

        self.assertEqual(
            statistics["total_reports"], 3
        )

        self.assertEqual(
            statistics["total_failed_attempts"], 17
        )

        self.assertEqual(
            statistics["high_risk_reports"], 1
        )

        self.assertEqual(
            statistics["medium_risk_reports"], 1
        )

        self.assertEqual(
            statistics["low_risk_reports"], 1
        )

        self.assertEqual(
            statistics["escalation_required"], 1
        )

        self.assertEqual(
            statistics["unique_users"], 3
        )


    # ----------------------------------------------
    # TEST 9 — INVALID REPORT
    # ----------------------------------------------

    def test_invalid_report(self):

        invalid_report = create_sample_report(
            failed_attempts=-5
        )

        with self.assertRaises(ValidationError):

            save_security_report(invalid_report)

        statistics = get_security_statistics()

        self.assertEqual(
            statistics["total_reports"],
            0
        )


    # ----------------------------------------------
    # TEST 10 — NONEXISTENT REPORT
    # ----------------------------------------------

    def test_nonexistent_report(self):

        report = get_security_report(99999)

        self.assertIsNone(report)


    # ----------------------------------------------
    # TEST 11 — DELETE REPORT
    # ----------------------------------------------

    def test_delete_report(self):

        report_id = save_security_report(
            create_sample_report()
        )

        deleted = delete_security_report(
            report_id
        )

        self.assertTrue(deleted)

        self.assertIsNone(
            get_security_report(report_id)
        )

        self.assertFalse(
            delete_security_report(report_id)
        )


    # ----------------------------------------------
    # TEST 12 — SQL INJECTION PROTECTION
    # ----------------------------------------------

    def test_sql_injection_protection(self):

        save_security_report(
            create_sample_report("admin")
        )

        malicious_username = "' OR 1=1 --"

        reports = get_all_security_reports(
            username=malicious_username
        )

        self.assertEqual(
            len(reports),
            0
        )

        statistics = get_security_statistics()

        self.assertEqual(
            statistics["total_reports"],
            1
        )


# ==================================================
# EXECUTE ALL TESTS
# ==================================================

if __name__ == "__main__":

    unittest.main(verbosity=2)