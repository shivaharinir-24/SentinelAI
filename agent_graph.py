from langgraph.graph import StateGraph, START, END

from agent_state import SecurityAgentState

from agent_nodes import (
    validation_node,
    retrieval_node,
    analysis_node,
    escalation_node,
    standard_handling_node,
    report_generation_node,
    route_after_validation,
    route_after_retrieval,
    route_after_analysis
)

from logger_config import get_logger


logger = get_logger(__name__)


# BUILD SECURITY AGENT GRAPH

def build_security_agent():

    workflow = StateGraph(SecurityAgentState)

    # REGISTER NODES

    workflow.add_node(
        "validation",
        validation_node
    )

    workflow.add_node(
        "retrieval",
        retrieval_node
    )

    workflow.add_node(
        "analysis",
        analysis_node
    )

    workflow.add_node(
        "escalation",
        escalation_node
    )

    workflow.add_node(
        "standard_handling",
        standard_handling_node
    )

    workflow.add_node(
        "report_generation",
        report_generation_node
    )

    # ENTRY POINT

    workflow.add_edge(
        START,
        "validation"
    )

    # VALIDATION ROUTING

    workflow.add_conditional_edges(
        "validation",
        route_after_validation,
        {
            "retrieve": "retrieval",
            "end": END
        }
    )

    # RETRIEVAL ROUTING

    workflow.add_conditional_edges(
        "retrieval",
        route_after_retrieval,
        {
            "analyze": "analysis",
            "end": END
        }
    )

    # AI ANALYSIS ROUTING

    workflow.add_conditional_edges(
        "analysis",
        route_after_analysis,
        {
            "escalate": "escalation",
            "standard": "standard_handling",
            "end": END
        }
    )

    # REPORT GENERATION CONNECTIONS

    workflow.add_edge(
        "escalation",
        "report_generation"
    )

    workflow.add_edge(
        "standard_handling",
        "report_generation"
    )

    # EXIT POINT

    workflow.add_edge(
        "report_generation",
        END
    )

    # COMPILE GRAPH

    agent = workflow.compile()

    logger.info(
        "SentinelAI security agent compiled successfully"
    )

    return agent


# INITIALIZE SECURITY AGENT

security_agent = build_security_agent()


# EXECUTE SECURITY AGENT

def run_security_agent(
    record: dict
) -> SecurityAgentState:

    logger.info("Security agent execution started")

    initial_state: SecurityAgentState = {
        "raw_record": record,
        "status": "pending",
        "error": None
    }

    final_state = security_agent.invoke(
        initial_state
    )

    logger.info(
        "Security agent execution finished with status: %s",
        final_state.get("status")
    )

    return final_state