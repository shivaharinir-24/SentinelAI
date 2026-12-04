from security_validator import (
    validate_security_record,
    validate_security_records
)

from ai_engine import generate_security_prompt


# ==========================================
# SINGLE RECORD TEST
# ==========================================

test_record = {
    "username": "Alice",
    "failed_attempts": 5,
    "threat_level": "Medium"
}

validated_record = validate_security_record(test_record)

if validated_record is not None:
    generated_prompt = generate_security_prompt(validated_record)

    print("Generated Prompt:", generated_prompt)

else:
    print("Security record validation failed.")


# ==========================================
# MULTIPLE RECORDS TEST
# ==========================================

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

validated_records = validate_security_records(test_records)

print("\nBatch Prompt Generation")
print("=" * 50)

for record in validated_records:

    generated_prompt = generate_security_prompt(record)

    print(generated_prompt)
    print("-" * 50)

# ==========================================
# AUTOMATED PROMPT VALIDATION
# ==========================================

for record in validated_records:

    prompt = generate_security_prompt(record)

    assert f"Username: {record.username}" in prompt

    assert f"Failed Login Attempts: {record.failed_attempts}" in prompt

    assert f"Initial Threat Level: {record.threat_level}" in prompt

    assert "ANALYSIS INSTRUCTIONS" in prompt

    assert "CONSTRAINTS" in prompt

    assert "Do not invent security evidence." in prompt

    print(f"Prompt validation passed for {record.username}")

assert len(validated_records) == len(test_records)

print("\nAll prompt validation tests passed successfully!")