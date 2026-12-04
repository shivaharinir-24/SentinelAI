from security_validator import validate_security_record


valid_record = {
    "username": "admin",
    "failed_attempts": 10,
    "threat_level": "High"
}


test_cases = [
    (
        "Valid record",
        valid_record,
        True
    ),
    (
        "Empty username",
        {**valid_record, "username": ""},
        False
    ),
    (
        "Whitespace username",
        {**valid_record, "username": "   "},
        False
    ),
    (
        "Negative attempts",
        {**valid_record, "failed_attempts": -5},
        False
    ),
    (
        "String attempts",
        {**valid_record, "failed_attempts": "10"},
        False
    ),
    (
        "Decimal attempts",
        {**valid_record, "failed_attempts": 2.5},
        False
    ),
    (
        "Boolean attempts",
        {**valid_record, "failed_attempts": True},
        False
    ),
    (
        "Invalid threat level",
        {**valid_record, "threat_level": "Critical"},
        False
    ),
    (
        "Missing username",
        {
            "failed_attempts": 10,
            "threat_level": "High"
        },
        False
    ),
    (
        "Unexpected field",
        {**valid_record, "unknown_field": "test"},
        False
    ),
    (
        "Oversized username",
        {**valid_record, "username": "a" * 101},
        False
    )
]


passed = 0


for name, record, expected in test_cases:

    result = validate_security_record(record)

    actual = result is not None

    assert actual == expected, f"FAILED: {name}"

    passed += 1

    print(f"PASSED: {name}")


print("\n" + "=" * 50)

print(f"Tests passed: {passed}/{len(test_cases)}")

print("ALL REQUEST VALIDATION TESTS PASSED!")