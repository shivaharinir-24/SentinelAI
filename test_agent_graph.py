from agent_graph import run_security_agent
from security_models import UnifiedSecurityReport
import json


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


successful_reports = []
rejected_records = 0


# EXECUTE AGENT WORKFLOW

for record in test_records:

    print("\n" + "=" * 60)

    print("Processing User:", record["username"])

    final_state = run_security_agent(record)

    status = final_state.get("status")

    print("Workflow Status:", status)


    # HANDLE REJECTED RECORDS

    if record["failed_attempts"] < 0:

        assert status == "rejected"

        assert final_state.get("unified_report") is None

        assert not final_state.get("retrieved_context")

        assert final_state.get("ai_analysis") is None

        rejected_records += 1

        print("Reason:", final_state.get("error"))

        print("Invalid record rejection verified!")

        continue


    # VERIFY SUCCESSFUL REPORTS

    assert status == "completed", final_state.get("error")

    report = final_state.get("unified_report")

    assert isinstance(report, UnifiedSecurityReport)

    assert len(report.ai_analysis.retrieved_sources) > 0


    # VERIFY ESCALATION POLICY

    expected_escalation = (
        report.threat_level.strip().lower() == "high"
        or report.ai_analysis.risk_level == "High"
    )

    assert report.escalation_required == expected_escalation

    successful_reports.append(report)


    # DISPLAY RESULTS

    print("Username:", report.username)

    print("Failed Attempts:", report.failed_attempts)

    print("Initial Threat Level:", report.threat_level)

    print("AI Risk Level:", report.ai_analysis.risk_level)

    print("Attack Type:", report.ai_analysis.attack_type)

    print("Escalation Required:", report.escalation_required)

    print("\nExplanation:")
    print(report.ai_analysis.explanation)

    print("\nRecommendation:")
    print(report.ai_analysis.recommendation)

    print("\nRetrieved Sources:")

    for source in report.ai_analysis.retrieved_sources:

        print("-", source)


# VERIFY FINAL RESULTS

assert len(successful_reports) == 2

assert rejected_records == 1

assert successful_reports[0].escalation_required is True


# SAVE GENERATED REPORTS

with open(
    "agent_security_reports.json",
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        [
            report.model_dump()
            for report in successful_reports
        ],
        file,
        indent=4,
        ensure_ascii=False
    )


# FINAL SUMMARY

print("\n" + "=" * 60)

print("SENTINELAI AGENT TEST SUMMARY")

print("=" * 60)

print("Total Records:", len(test_records))

print("Successful Reports:", len(successful_reports))

print("Rejected Records:", rejected_records)

print("Reports saved to agent_security_reports.json")

print("\nALL LIVE AGENT WORKFLOW TESTS PASSED!")