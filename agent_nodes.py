from agent_state import SecurityAgentState
from security_validator import validate_security_record
from logger_config import get_logger
from rag_engine import (
    generate_retrieval_query,
    retrieve_relevant_knowledge,
    format_retrieved_context
)
from ai_engine import (
    generate_rag_security_prompt,
    initialize_structured_llm
)

from security_models import AIThreatAnalysis
from report_generator import generate_unified_report

logger = get_logger(__name__)


# SECURITY VALIDATION NODE

def validation_node(
    state: SecurityAgentState
) -> SecurityAgentState:

    logger.info("Agent validation node started")

    raw_record = state["raw_record"]

    validated_record = validate_security_record(
        raw_record
    )

    if validated_record is None:

        logger.warning("Agent rejected invalid security record")

        return {
            "validated_record": None,
            "status": "rejected",
            "error": "Invalid security record"
        }

    logger.info("Agent security validation successful")

    return {
        "validated_record": validated_record,
        "status": "validated",
        "error": None
    }

# KNOWLEDGE RETRIEVAL NODE

def retrieval_node(
    state: SecurityAgentState
) -> SecurityAgentState:

    logger.info("Agent knowledge retrieval node started")

    try:

        record = state.get("validated_record")

        if record is None:
            raise ValueError("Validated record is missing")

        query = generate_retrieval_query(record)

        documents = retrieve_relevant_knowledge(
            query=query,
            k=3
        )

        if not documents:
            raise ValueError("No knowledge documents retrieved")

        context = format_retrieved_context(documents)

        sources = list(dict.fromkeys(
            document.metadata["source"]
            for document in documents
            if "source" in document.metadata
        ))

        logger.info(
            "Agent retrieved %d knowledge chunks",
            len(documents)
        )

        return {
            "retrieval_query": query,
            "retrieved_context": context,
            "retrieved_sources": sources,
            "status": "retrieved",
            "error": None
        }

    except Exception as e:

        logger.error(
            "Agent knowledge retrieval failed: %s",
            type(e).__name__
        )

        return {
            "retrieval_query": "",
            "retrieved_context": "",
            "retrieved_sources": [],
            "status": "failed",
            "error": "Knowledge retrieval failed"
        }

# AI ANALYSIS NODE

def analysis_node(
    state: SecurityAgentState
) -> SecurityAgentState:

    logger.info("Agent AI analysis node started")

    try:

        record = state.get("validated_record")

        context = state.get("retrieved_context", "")

        sources = state.get("retrieved_sources", [])

        if record is None:
            raise ValueError("Validated record is missing")

        if not context.strip():
            raise ValueError("Retrieved context is missing")

        prompt = generate_rag_security_prompt(
            record,
            context
        )

        structured_llm = initialize_structured_llm()

        analysis = structured_llm.invoke(prompt)

        if not isinstance(analysis, AIThreatAnalysis):
            raise TypeError("Invalid AI analysis response")

        analysis.retrieved_sources = sources.copy()

        logger.info(
            "Agent AI analysis completed with risk level: %s",
            analysis.risk_level
        )

        return {
            "ai_analysis": analysis,
            "status": "analyzed",
            "error": None
        }

    except Exception as e:

        logger.error(
            "Agent AI analysis failed: %s",
            type(e).__name__
        )

        return {
            "ai_analysis": None,
            "status": "failed",
            "error": "AI threat analysis failed"
        }    

# CONDITIONAL ROUTING FUNCTIONS

def route_after_validation(
    state: SecurityAgentState
) -> str:

    if state.get("status") == "validated":
        return "retrieve"

    return "end"


def route_after_retrieval(
    state: SecurityAgentState
) -> str:

    if state.get("status") == "retrieved":
        return "analyze"

    return "end"


def route_after_analysis(
    state: SecurityAgentState
) -> str:

    if state.get("status") != "analyzed":
        return "end"

    record = state.get("validated_record")

    analysis = state.get("ai_analysis")

    if record is None or analysis is None:
        return "end"

    if (
        record.threat_level.strip().lower() == "high"
        or analysis.risk_level == "High"
    ):
        return "escalate"

    return "standard"

# RISK ESCALATION NODE

def escalation_node(
    state: SecurityAgentState
) -> SecurityAgentState:

    logger.warning(
        "High-risk security event requires human review"
    )

    return {
        "escalation_required": True
    }

# STANDARD HANDLING NODE

def standard_handling_node(
    state: SecurityAgentState
) -> SecurityAgentState:

    logger.info(
        "Security event assigned to standard handling"
    )

    return {
        "escalation_required": False
    }

# REPORT GENERATION NODE

def report_generation_node(
    state: SecurityAgentState
) -> SecurityAgentState:

    logger.info("Agent report generation node started")

    try:

        record = state.get("validated_record")

        analysis = state.get("ai_analysis")

        escalation_required = state.get(
            "escalation_required"
        )

        if record is None:
            raise ValueError("Validated record is missing")

        if analysis is None:
            raise ValueError("AI analysis is missing")

        if escalation_required is None:
            raise ValueError("Escalation decision is missing")

        report = generate_unified_report(
            record,
            analysis
        )

        report.escalation_required = escalation_required

        logger.info(
            "Agent report generated successfully"
        )

        return {
            "unified_report": report,
            "status": "completed",
            "error": None
        }

    except Exception as e:

        logger.error(
            "Agent report generation failed: %s",
            type(e).__name__
        )

        return {
            "unified_report": None,
            "status": "failed",
            "error": "Report generation failed"
        }