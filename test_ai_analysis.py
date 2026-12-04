from security_validator import validate_security_record
from ai_engine import analyze_security_record
from security_models import AIThreatAnalysis


# ==========================================
# TEST SECURITY RECORD
# ==========================================

test_record = {
    "username": "admin",
    "failed_attempts": 10,
    "threat_level": "High"
}


# ==========================================
# VALIDATE SECURITY RECORD
# ==========================================

validated_record = validate_security_record(test_record)


# ==========================================
# AI THREAT ANALYSIS
# ==========================================

if validated_record is not None:

    analysis = analyze_security_record(validated_record)

    print("\nAI THREAT ANALYSIS")
    print("=" * 50)

    print("Attack Type:", analysis.attack_type)
    print("Risk Level:", analysis.risk_level)
    print("Explanation:", analysis.explanation)
    print("Recommendation:", analysis.recommendation)

        # ==========================================
    # STRUCTURED RESPONSE VERIFICATION
    # ==========================================

    assert isinstance(analysis, AIThreatAnalysis)

    assert analysis.attack_type.strip()

    assert analysis.risk_level in ["Low", "Medium", "High"]

    assert analysis.explanation.strip()

    assert analysis.recommendation.strip()

    print("\nAll AI response validation tests passed!")

else:
    print("Security record validation failed.")

# ==========================================
# INVALID SECURITY RECORD TEST
# ==========================================

invalid_record = {
    "username": "David",
    "failed_attempts": -5,
    "threat_level": "Low"
}

validated_invalid_record = validate_security_record(invalid_record)

assert validated_invalid_record is None

if validated_invalid_record is not None:

    analysis = analyze_security_record(validated_invalid_record)

else:
    print("\nInvalid security record rejected successfully.")
    print("AI analysis skipped.")
    print("Unnecessary API request prevented.")

print("\nIntegration test passed successfully!")