from security_models import SecurityReport
from pydantic import ValidationError
from logger_config import get_logger


logger = get_logger(__name__)


# VALIDATE SINGLE RECORD

def validate_security_record(
    record: dict
) -> SecurityReport | None:

    try:

        validated_record = SecurityReport.model_validate(
            record
        )

        return validated_record

    except ValidationError as e:

        logger.warning(
            "Security record rejected: %d validation errors",
            e.error_count()
        )

        return None


# VALIDATE MULTIPLE RECORDS

def validate_security_records(
    records: list[dict]
) -> list[SecurityReport]:

    valid_records = []

    for record in records:

        validated_record = validate_security_record(
            record
        )

        if validated_record is not None:

            valid_records.append(
                validated_record
            )

    return valid_records