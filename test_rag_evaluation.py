from pipeline import process_security_records
from security_models import UnifiedSecurityReport
from rag_engine import load_knowledge_documents


test_records = [
    {
        "username": "admin",
        "failed_attempts": 10,
        "threat_level": "High"
    },
    {
        "username": "John",
        "failed_attempts": 2,
        "threat_level": "Low"
    },
    {
        "username": "David",
        "failed_attempts": -5,
        "threat_level": "Low"
    }
]


# LOAD VALID KNOWLEDGE SOURCES

valid_sources = {
    document.metadata["source"]
    for document in load_knowledge_documents()
}


# EXECUTE RAG PIPELINE

reports = process_security_records(test_records)


# EVALUATE GENERATED REPORTS

assert len(reports) == 2

assert [report.username for report in reports] == [
    "admin", "John"
]

for report in reports:

    assert isinstance(report, UnifiedSecurityReport)

    analysis = report.ai_analysis

    assert analysis.attack_type.strip()

    assert analysis.explanation.strip()

    assert analysis.recommendation.strip()

    assert analysis.risk_level in [
        "Low", "Medium", "High"
    ]

    assert len(analysis.retrieved_sources) > 0

    assert set(analysis.retrieved_sources).issubset(
        valid_sources
    )

    print("\n" + "=" * 60)

    print("Username:", report.username)

    print("Initial Threat Level:", report.threat_level)

    print("AI Risk Level:", analysis.risk_level)

    print("Attack Type:", analysis.attack_type)

    print("\nExplanation:")
    print(analysis.explanation)

    print("\nRecommendation:")
    print(analysis.recommendation)

    print("\nRetrieved Knowledge Sources:")

    for source in analysis.retrieved_sources:
        print("-", source)


print("\n" + "=" * 60)

print("ALL RAG EVALUATION TESTS PASSED!")
print("Source attribution verified!")
print("Invalid record rejection verified!")
print("Integrated RAG pipeline verified!")