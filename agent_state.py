from typing import TypedDict, Literal

from security_models import (
    SecurityReport,
    AIThreatAnalysis,
    UnifiedSecurityReport
)


class SecurityAgentState(TypedDict, total=False):

    raw_record: dict

    validated_record: SecurityReport | None

    retrieval_query: str

    retrieved_context: str

    retrieved_sources: list[str]

    ai_analysis: AIThreatAnalysis | None

    escalation_required: bool

    unified_report: UnifiedSecurityReport | None

    status: Literal[
        "pending",
        "validated",
        "rejected",
        "retrieved",
        "analyzed",
        "completed",
        "failed"
    ]

    error: str | None