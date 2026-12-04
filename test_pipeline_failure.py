from unittest.mock import patch
from pipeline import process_security_records
from security_models import AIThreatAnalysis


test_records = [
    {
        "username": "admin",
        "failed_attempts": 10,
        "threat_level": "High"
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


admin_analysis = AIThreatAnalysis(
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


with patch(
    "pipeline.analyze_security_record"
) as mock_analysis:

    mock_analysis.side_effect = [
        admin_analysis,
        TimeoutError("Simulated API timeout"),
        john_analysis
    ]

    reports = process_security_records(test_records)

    assert mock_analysis.call_count == 3


assert len(reports) == 2

assert reports[0].username == "admin"

assert reports[1].username == "John"

print("\nAll failure handling tests passed!")
print("Simulated API failure handled successfully!")
print("Remaining records processed successfully!")