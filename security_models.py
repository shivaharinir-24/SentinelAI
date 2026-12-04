from pydantic import BaseModel, Field, ConfigDict
from typing import Literal


# SECURITY EVENT MODEL

class SecurityReport(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True
    )

    username: str = Field(
        min_length=1,
        max_length=100
    )

    failed_attempts: int = Field(
        ge=0,
        strict=True
    )

    threat_level: Literal[
        "Low",
        "Medium",
        "High"
    ]


# AI THREAT ANALYSIS MODEL

class AIThreatAnalysis(BaseModel):

    attack_type: str = Field(
        description=(
            "The suspected type of cybersecurity attack"
        )
    )

    risk_level: Literal[
        "Low",
        "Medium",
        "High"
    ] = Field(
        description=(
            "The severity level of the suspected threat"
        )
    )

    explanation: str = Field(
        description=(
            "Explain the suspected threat using available "
            "evidence without claiming an attack is confirmed"
        )
    )

    recommendation: str = Field(
        description=(
            "Suggest practical defensive actions to "
            "investigate and mitigate the suspected threat"
        )
    )

    retrieved_sources: list[str] = Field(
        default_factory=list,
        description=(
            "Knowledge sources retrieved during threat analysis"
        )
    )


# UNIFIED SECURITY REPORT MODEL

class UnifiedSecurityReport(SecurityReport):

    ai_analysis: AIThreatAnalysis

    escalation_required: bool | None = None