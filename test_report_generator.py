import json

from security_models import SecurityReport, AIThreatAnalysis

from report_generator import (
    generate_unified_report,
    save_unified_report
)

from security_models import (
    SecurityReport,
    AIThreatAnalysis,
    UnifiedSecurityReport
)

test_record = SecurityReport(
    username="admin",
    failed_attempts=10,
    threat_level="High"
)

test_analysis = AIThreatAnalysis(
    attack_type="Suspected Brute Force Attack",
    risk_level="High",
    explanation="Multiple failed login attempts may indicate unauthorized access attempts.",
    recommendation="Enable MFA and review authentication logs."
)

unified_report = generate_unified_report(
    test_record,
    test_analysis
)

print("Username:", unified_report.username)
print("Failed Attempts:", unified_report.failed_attempts)
print("Threat Level:", unified_report.threat_level)

print("Attack Type:", unified_report.ai_analysis.attack_type)
print("AI Risk Level:", unified_report.ai_analysis.risk_level)
print("Explanation:", unified_report.ai_analysis.explanation)
print("Recommendation:", unified_report.ai_analysis.recommendation)

# ==========================================
# SAVE UNIFIED REPORT
# ==========================================

filename = "test_unified_security_report.json"

save_unified_report(unified_report, filename)

# ==========================================
# LOAD SAVED REPORT
# ==========================================

with open(filename, "r", encoding="utf-8") as f:
    saved_report = json.load(f)

print("\nSAVED SECURITY REPORT")
print("=" * 50)

print("Username:", saved_report["username"])
print("Failed Attempts:", saved_report["failed_attempts"])
print("Threat Level:", saved_report["threat_level"])
print("Attack Type:", saved_report["ai_analysis"]["attack_type"])
print("AI Risk Level:", saved_report["ai_analysis"]["risk_level"])

# ==========================================
# AUTOMATED REPORT VALIDATION
# ==========================================

assert isinstance(unified_report, UnifiedSecurityReport)

assert unified_report.username == test_record.username

assert unified_report.failed_attempts == test_record.failed_attempts

assert unified_report.threat_level == test_record.threat_level

assert unified_report.ai_analysis == test_analysis


# ==========================================
# ROUND-TRIP VALIDATION
# ==========================================

reconstructed_report = UnifiedSecurityReport.model_validate(
    saved_report
)

assert reconstructed_report == unified_report

assert saved_report == unified_report.model_dump()

print("\nAll unified report validation tests passed!")
print("Round-trip validation successful!")
print("No report data was lost or modified.")