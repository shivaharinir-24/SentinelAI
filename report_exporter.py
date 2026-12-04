import json
import csv
import io
from datetime import datetime, timezone


# ==================================================
# GENERATE REPORT FILENAME
# ==================================================

def generate_report_filename(prefix, extension):

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S"
    )

    return f"{prefix}_{timestamp}.{extension}"


# ==================================================
# EXPORT SINGLE SECURITY REPORT AS JSON
# ==================================================

def export_single_report_json(report):

    return json.dumps(
        report,
        indent=4,
        ensure_ascii=False
    ).encode("utf-8")


# ==================================================
# EXPORT COMPLETE BATCH REPORT AS JSON
# ==================================================

def export_batch_report_json(result):

    return json.dumps(
        result,
        indent=4,
        ensure_ascii=False
    ).encode("utf-8")


# ==================================================
# PROTECT CSV CELLS FROM FORMULA INJECTION
# ==================================================

def sanitize_csv_value(value):

    if isinstance(value, str):

        if value.lstrip().startswith(
            ("=", "+", "-", "@")
        ) or value.startswith(("\t", "\r", "\n")):

            return "'" + value

    return value


# ==================================================
# CONVERT SECURITY REPORTS INTO CSV
# ==================================================

def export_security_reports_csv(reports):

    output = io.StringIO()

    fieldnames = [
        "report_id",
        "created_at_utc",
        "username",
        "failed_attempts",
        "initial_threat_level",
        "ai_risk_level",
        "attack_type",
        "explanation",
        "recommendation",
        "escalation_required",
        "retrieved_sources"
    ]

    writer = csv.DictWriter(
        output,
        fieldnames=fieldnames
    )

    writer.writeheader()

    for report in reports:

        analysis = report.get("ai_analysis", {})

        record = {
            "report_id": report.get("id", ""),
            "created_at_utc": report.get(
                "created_at", ""
            ),
            "username": report.get("username", ""),
            "failed_attempts": report.get(
                "failed_attempts", 0
            ),
            "initial_threat_level": report.get(
                "threat_level", ""
            ),
            "ai_risk_level": analysis.get(
                "risk_level", ""
            ),
            "attack_type": analysis.get(
                "attack_type", ""
            ),
            "explanation": analysis.get(
                "explanation", ""
            ),
            "recommendation": analysis.get(
                "recommendation", ""
            ),
            "escalation_required": report.get(
                "escalation_required"
            ),
            "retrieved_sources": "; ".join(
                analysis.get("retrieved_sources", [])
            )
        }

        safe_record = {
            key: sanitize_csv_value(value)
            for key, value in record.items()
        }

        writer.writerow(safe_record)

    return output.getvalue().encode("utf-8-sig")