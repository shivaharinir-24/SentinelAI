from pipeline import process_security_records
from report_generator import save_batch_reports
import json
from security_models import UnifiedSecurityReport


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
        "username": "David",
        "failed_attempts": -5,
        "threat_level": "Low"
    }
]


# PROCESS SECURITY RECORDS

reports = process_security_records(test_records)


# DISPLAY PROCESSING SUMMARY

print("\nPIPELINE PROCESSING SUMMARY")
print("=" * 50)

print("Total Records:", len(test_records))
print("Generated Reports:", len(reports))
print("Rejected Records:", len(test_records) - len(reports))


# DISPLAY UNIFIED REPORTS

for report in reports:

    print("\nUsername:", report.username)
    print("Threat Level:", report.threat_level)
    print("Attack Type:", report.ai_analysis.attack_type)
    print("AI Risk Level:", report.ai_analysis.risk_level)

    print("-" * 50)


# EXPORT BATCH REPORTS

save_batch_reports(
    reports,
    "test_batch_security_reports.json"
)

# ==========================================
# AUTOMATED PIPELINE VERIFICATION
# ==========================================

assert len(test_records) == 3

assert len(reports) == 2

assert all(
    isinstance(report, UnifiedSecurityReport)
    for report in reports
)

processed_usernames = [
    report.username
    for report in reports
]

assert processed_usernames == ["admin", "Alice"]

assert "David" not in processed_usernames


# ==========================================
# VERIFY SAVED JSON REPORTS
# ==========================================

with open(
    "test_batch_security_reports.json",
    "r",
    encoding="utf-8"
) as f:

    saved_reports = json.load(f)

assert len(saved_reports) == 2

assert saved_reports == [
    report.model_dump()
    for report in reports
]

print("\nAll pipeline verification tests passed!")
print("Invalid records rejected successfully!")
print("Batch JSON export verified!")
print("End-to-end batch processing successful!")