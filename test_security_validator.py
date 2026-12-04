from security_validator import (
    validate_security_record,
    validate_security_records
)

test_record = {
    "username": "Alice",
    "failed_attempts": 5,
    "threat_level": "Medium"

}

validated_record = validate_security_record(test_record)

print("Validated Record:", validated_record)
print("Data Type:", type(validated_record))

invalid_record = {
    "username": "David",
    "failed_attempts": -5,
    "threat_level": "Low"
}

invalid_result = validate_security_record(invalid_record)
print("Invalid Record Result:", invalid_result)

invalid_result = validate_security_record(invalid_record)

invalid_result = validate_security_record(invalid_record)

if invalid_result is not None:
    print("Validation Successful:", invalid_result)
else:
    print("Invalid security record rejected successfully.")

print("Program continues without crashing.")

test_records = [
    {"username": "admin", "failed_attempts": 10, "threat_level": "High"},
    {"username": "Alice", "failed_attempts": 5, "threat_level": "Medium"},
    {"username": "David", "failed_attempts": -5, "threat_level": "Low"},
    {"username": "John", "failed_attempts": 2, "threat_level": "Low"},
    {"username": "Sarah", "failed_attempts": -3, "threat_level": "Medium"}
]

valid_records = validate_security_records(test_records)

print("Total Records:", len(test_records))
print("Valid Records:", len(valid_records))
print("Invalid Records:", len(test_records) - len(valid_records))

for record in valid_records:
    print(record.username, record.threat_level)