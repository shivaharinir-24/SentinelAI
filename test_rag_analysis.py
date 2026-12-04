from security_models import SecurityReport, AIThreatAnalysis
from ai_engine import analyze_security_record_with_rag


# CREATE SECURITY EVENT

record = SecurityReport(
    username="admin",
    failed_attempts=10,
    threat_level="High"
)


# PERFORM RAG-POWERED ANALYSIS

analysis = analyze_security_record_with_rag(record)


# DISPLAY RESULTS

print("\nRAG-POWERED THREAT INTELLIGENCE")
print("=" * 60)

print("Username:", record.username)

print("Failed Attempts:", record.failed_attempts)

print("Initial Threat Level:", record.threat_level)

print("\nSuspected Attack Type:")
print(analysis.attack_type)

print("\nAI Risk Level:")
print(analysis.risk_level)

print("\nAI Explanation:")
print(analysis.explanation)

print("\nRecommended Mitigation:")
print(analysis.recommendation)


# AUTOMATED VERIFICATION

assert isinstance(analysis, AIThreatAnalysis)

assert analysis.attack_type.strip()

assert analysis.risk_level in ["Low", "Medium", "High"]

assert analysis.explanation.strip()

assert analysis.recommendation.strip()


print("\nAll RAG analysis tests passed!")
print("Knowledge-grounded AI processing successful!")