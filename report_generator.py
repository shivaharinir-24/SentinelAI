import json

from security_models import (
    SecurityReport,
    AIThreatAnalysis,
    UnifiedSecurityReport
)


def generate_unified_report(
    record: SecurityReport,
    analysis: AIThreatAnalysis
) -> UnifiedSecurityReport:

    unified_data = {
        **record.model_dump(),
        "ai_analysis": analysis.model_dump()
    }

    unified_report = UnifiedSecurityReport.model_validate(
        unified_data
    )

    return unified_report

# ==========================================
# SAVE UNIFIED SECURITY REPORT
# ==========================================

def save_unified_report(
    report: UnifiedSecurityReport,
    filename: str
) -> None:

    report_data = report.model_dump()

    with open(filename, "w", encoding="utf-8") as f:

        json.dump(
            report_data,
            f,
            indent=4,
            ensure_ascii=False
        )

    print(f"Unified security report saved to {filename}")

def save_batch_reports(
    reports: list[UnifiedSecurityReport],
    filename: str
) -> None:

    report_data = [
        report.model_dump()
        for report in reports
    ]

    with open(filename, "w", encoding="utf-8") as f:

        json.dump(
            report_data,
            f,
            indent=4,
            ensure_ascii=False
        )

    print(f"{len(reports)} security reports saved to {filename}")