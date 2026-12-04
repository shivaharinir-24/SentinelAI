import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from pipeline import process_security_records
from report_generator import save_batch_reports
from security_models import AIThreatAnalysis, UnifiedSecurityReport


test_records = [
    {
        "username": "admin",
        "failed_attempts": 10,
        "threat_level": "High"
    },
    {
        "username": "David",
        "failed_attempts": -5,
        "threat_level": "Low"
    },
    {
        "username": "Alice",
        "failed_attempts": 5,
        "threat_level": "Medium"
    },
    {
        "username": "John",
        "failed_attempts": 2,
        "threat_level": "Low"
    }
]


mock_analysis = AIThreatAnalysis(
    attack_type="Suspected Brute Force Attack",
    risk_level="High",
    explanation="Multiple failed login attempts.",
    recommendation="Enable MFA and review logs."
)


john_analysis = AIThreatAnalysis(
    attack_type="No confirmed attack",
    risk_level="Low",
    explanation="Limited failed login attempts.",
    recommendation="Continue monitoring."
)


# TEST COMPLETE PROCESSING PIPELINE

with patch("pipeline.analyze_security_record") as mock:

    mock.side_effect = [
        mock_analysis,
        TimeoutError("Simulated API failure"),
        john_analysis
    ]

    reports = process_security_records(test_records)

    assert mock.call_count == 3


# VERIFY SUCCESSFUL REPORTS

assert len(reports) == 2

assert [report.username for report in reports] == [
    "admin", "John"
]

assert all(
    isinstance(report, UnifiedSecurityReport)
    for report in reports
)


# VERIFY JSON EXPORT AND RECONSTRUCTION

with TemporaryDirectory() as temp_dir:

    filename = Path(temp_dir) / "reports.json"

    save_batch_reports(reports, str(filename))

    with open(filename, "r", encoding="utf-8") as f:

        saved_data = json.load(f)

    reconstructed_reports = [
        UnifiedSecurityReport.model_validate(record)
        for record in saved_data
    ]

    assert reconstructed_reports == reports


print("\nALL END-TO-END TESTS PASSED!")
print("Security validation: PASSED")
print("AI processing: PASSED")
print("Failure handling: PASSED")
print("Report generation: PASSED")
print("JSON export: PASSED")
print("Data reconstruction: PASSED")