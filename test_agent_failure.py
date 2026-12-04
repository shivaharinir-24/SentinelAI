from unittest.mock import patch, MagicMock

from langchain_core.documents import Document

from agent_graph import run_security_agent

from security_models import AIThreatAnalysis


# SAMPLE SECURITY RECORD

record = {
    "username": "John",
    "failed_attempts": 2,
    "threat_level": "Low"
}


# MOCK KNOWLEDGE DOCUMENT

mock_documents = [
    Document(
        page_content="Monitor authentication logs.",
        metadata={
            "source": "account_security.txt"
        }
    )
]


# MOCK AI RESPONSE

def create_mock_analysis(risk_level):

    return AIThreatAnalysis(
        attack_type="Suspicious authentication activity",
        risk_level=risk_level,
        explanation="Insufficient evidence to confirm an attack.",
        recommendation="Monitor authentication logs."
    )


# TEST 1 — STANDARD HANDLING

with patch(
    "agent_nodes.retrieve_relevant_knowledge",
    return_value=mock_documents
):

    with patch(
        "agent_nodes.initialize_structured_llm"
    ) as mock_llm:

        mock_model = MagicMock()

        mock_model.invoke.return_value = (
            create_mock_analysis("Low")
        )

        mock_llm.return_value = mock_model

        result = run_security_agent(record)

        assert result["status"] == "completed"

        assert result["escalation_required"] is False

        assert result["unified_report"].escalation_required is False

        print("\nTEST 1 PASSED: Standard handling")


# TEST 2 — AI HIGH-RISK ESCALATION

with patch(
    "agent_nodes.retrieve_relevant_knowledge",
    return_value=mock_documents
):

    with patch(
        "agent_nodes.initialize_structured_llm"
    ) as mock_llm:

        mock_model = MagicMock()

        mock_model.invoke.return_value = (
            create_mock_analysis("High")
        )

        mock_llm.return_value = mock_model

        result = run_security_agent(record)

        assert result["status"] == "completed"

        assert result["escalation_required"] is True

        assert result["unified_report"].escalation_required is True

        print("TEST 2 PASSED: AI high-risk escalation")


# TEST 3 — RETRIEVAL FAILURE

with patch(
    "agent_nodes.retrieve_relevant_knowledge",
    side_effect=RuntimeError("Simulated retrieval failure")
):

    with patch(
        "agent_nodes.initialize_structured_llm"
    ) as mock_llm:

        result = run_security_agent(record)

        assert result["status"] == "failed"

        assert result.get("unified_report") is None

        mock_llm.assert_not_called()

        print("TEST 3 PASSED: Retrieval failure handling")


# TEST 4 — LLM FAILURE

with patch(
    "agent_nodes.retrieve_relevant_knowledge",
    return_value=mock_documents
):

    with patch(
        "agent_nodes.initialize_structured_llm"
    ) as mock_llm:

        mock_model = MagicMock()

        mock_model.invoke.side_effect = TimeoutError(
            "Simulated API timeout"
        )

        mock_llm.return_value = mock_model

        result = run_security_agent(record)

        assert result["status"] == "failed"

        assert result.get("unified_report") is None

        print("TEST 4 PASSED: LLM failure handling")


# FINAL SUMMARY

print("\n" + "=" * 60)

print("ALL MOCK AGENT TESTS PASSED!")

print("Conditional routing verified!")

print("Failure handling verified!")

print("No external API calls required!")