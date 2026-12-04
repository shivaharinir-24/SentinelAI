import unittest
import json
import csv
import io

from report_exporter import (
    generate_report_filename,
    export_single_report_json,
    export_batch_report_json,
    sanitize_csv_value,
    export_security_reports_csv
)


class TestReportExporter(unittest.TestCase):

    def setUp(self):

        self.report = {
            "id": 1,
            "created_at": "2026-12-04T12:28:25.036Z",
            "username": "docker_test_admin",
            "failed_attempts": 15,
            "threat_level": "High",
            "ai_analysis": {
                "risk_level": "Medium",
                "attack_type": "Suspected Brute Force",
                "explanation": "Multiple failed login attempts.",
                "recommendation": "Enable MFA.",
                "retrieved_sources": [
                    "brute_force.txt",
                    "account_security.txt"
                ]
            },
            "escalation_required": True
        }

    def read_csv(self, reports):

        csv_data = export_security_reports_csv(reports)

        return list(
            csv.DictReader(
                io.StringIO(
                    csv_data.decode("utf-8-sig")
                )
            )
        )

    # TEST 1: Filename generation

    def test_generate_report_filename(self):

        filename = generate_report_filename(
            "security_report", "json"
        )

        self.assertRegex(
            filename,
            r"^security_report_\d{8}_\d{6}\.json$"
        )

    # TEST 2: Single JSON export

    def test_single_json_export(self):

        result = export_single_report_json(
            self.report
        )

        decoded = json.loads(result)

        self.assertEqual(decoded, self.report)

    # TEST 3: Batch JSON export

    def test_batch_json_export(self):

        batch = {
            "status": "success",
            "reports": [self.report]
        }

        result = export_batch_report_json(batch)

        self.assertEqual(
            json.loads(result),
            batch
        )

    # TEST 4: CSV report ID

    def test_csv_report_id(self):

        rows = self.read_csv([self.report])

        self.assertEqual(
            rows[0]["report_id"], "1"
        )

    # TEST 5: CSV creation timestamp

    def test_csv_creation_timestamp(self):

        rows = self.read_csv([self.report])

        self.assertEqual(
            rows[0]["created_at_utc"],
            "2026-12-04T12:28:25.036Z"
        )

    # TEST 6: CSV security information

    def test_csv_security_fields(self):

        rows = self.read_csv([self.report])

        self.assertEqual(
            rows[0]["username"],
            "docker_test_admin"
        )

        self.assertEqual(
            rows[0]["failed_attempts"], "15"
        )

        self.assertEqual(
            rows[0]["initial_threat_level"], "High"
        )

        self.assertEqual(
            rows[0]["ai_risk_level"], "Medium"
        )

        self.assertEqual(
            rows[0]["escalation_required"], "True"
        )

    # TEST 7: Retrieved knowledge sources

    def test_csv_retrieved_sources(self):

        rows = self.read_csv([self.report])

        self.assertEqual(
            rows[0]["retrieved_sources"],
            "brute_force.txt; account_security.txt"
        )

    # TEST 8: Backward compatibility

    def test_missing_report_metadata(self):

        legacy_report = self.report.copy()

        legacy_report.pop("id")
        legacy_report.pop("created_at")

        rows = self.read_csv([legacy_report])

        self.assertEqual(
            rows[0]["report_id"], ""
        )

        self.assertEqual(
            rows[0]["created_at_utc"], ""
        )

    # TEST 9: CSV formula injection mitigation

    def test_csv_formula_injection(self):

        dangerous_values = [
            "=1+1",
            "+123",
            "-123",
            "@SUM(A1:A2)",
            "  =1+1",
            "\tadmin",
            "\radmin",
            "\nadmin"
        ]

        for value in dangerous_values:

            with self.subTest(value=value):

                self.assertEqual(
                    sanitize_csv_value(value),
                    "'" + value
                )

    # TEST 10: Normal values remain unchanged

    def test_safe_csv_values(self):

        self.assertEqual(
            sanitize_csv_value("admin"), "admin"
        )

        self.assertEqual(
            sanitize_csv_value(15), 15
        )

        self.assertIsNone(
            sanitize_csv_value(None)
        )

    # TEST 11: Formula mitigation during CSV export

    def test_csv_export_injection_mitigation(self):

        unsafe_report = self.report.copy()

        unsafe_report["username"] = "=1+1"

        rows = self.read_csv([unsafe_report])

        self.assertEqual(
            rows[0]["username"], "'=1+1"
        )

    # TEST 12: Empty CSV export

    def test_empty_csv_export(self):

        csv_data = export_security_reports_csv([])

        reader = csv.DictReader(
            io.StringIO(
                csv_data.decode("utf-8-sig")
            )
        )

        self.assertEqual(list(reader), [])

        self.assertIn(
            "report_id", reader.fieldnames
        )

        self.assertIn(
            "created_at_utc", reader.fieldnames
        )

    # TEST 13: Multiple report export

    def test_multiple_report_export(self):

        second_report = self.report.copy()

        second_report["id"] = 2
        second_report["username"] = "alice"

        rows = self.read_csv(
            [self.report, second_report]
        )

        self.assertEqual(len(rows), 2)

        self.assertEqual(
            rows[0]["report_id"], "1"
        )

        self.assertEqual(
            rows[1]["report_id"], "2"
        )

    # TEST 14: UTF-8 BOM encoding

    def test_csv_encoding(self):

        csv_data = export_security_reports_csv(
            [self.report]
        )

        self.assertTrue(
            csv_data.startswith(b"\xef\xbb\xbf")
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)