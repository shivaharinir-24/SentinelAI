from security_models import UnifiedSecurityReport
from security_validator import validate_security_record
from ai_engine import (
    analyze_security_record_with_rag as analyze_security_record
)
from report_generator import generate_unified_report
from logger_config import get_logger


logger = get_logger(__name__)


def process_security_record(
    record: dict
) -> UnifiedSecurityReport | None:

    try:

        logger.info("Processing security record")

        validated_record = validate_security_record(record)

        if validated_record is None:

            logger.warning("Invalid security record rejected")

            return None

        logger.info("Security record validated successfully")

        analysis = analyze_security_record(validated_record)

        logger.info("AI threat analysis completed")

        unified_report = generate_unified_report(
            validated_record,
            analysis
        )

        logger.info("Unified security report generated")

        return unified_report

    except Exception as e:

        logger.error(
            "Security processing failed: %s",
            type(e).__name__
        )

        return None


def process_security_records(
    records: list[dict]
) -> list[UnifiedSecurityReport]:

    logger.info(
        "Batch processing started: %d records",
        len(records)
    )

    unified_reports = []

    for record in records:

        report = process_security_record(record)

        if report is not None:

            unified_reports.append(report)

    logger.info(
        "Batch completed: Total=%d, Successful=%d, Unsuccessful=%d",
        len(records),
        len(unified_reports),
        len(records) - len(unified_reports)
    )

    return unified_reports