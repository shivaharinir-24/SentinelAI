import json
from openai import OpenAI
from pydantic import BaseModel
from pydantic import ValidationError
from typing import Literal
from pydantic import Field

client = OpenAI()

login_records = [
    {"username": "admin", "failed_attempts": 5},
    {"username": "john", "failed_attempts": 1},
    {"username": "alice", "failed_attempts": 4},
    {"username": "david", "failed_attempts": 0}
]


def detect_suspicious_logins(records):
    suspicious_users = []
    for record in records:
        if record["failed_attempts"] >= 3:
            suspicious_users.append(record["username"])
    return suspicious_users

result = detect_suspicious_logins(login_records)
print("Suspicious users with multiple failed login attempts:", len(result))
print("Suspicious users with multiple failed login attempts:", result)

def classify_threat_level(failed_attempts):
    if failed_attempts >= 6:
        return "High"
    elif failed_attempts >= 3:
        return "Medium"
    else:
        return "Low"    


for record in login_records:
    username = record["username"]
    failed_attempts = record["failed_attempts"]

    severity = classify_threat_level(failed_attempts)
    print(f"User: {username}, Failed Attempts: {failed_attempts}, Threat Level: {severity}")

security_reports = []
for record in login_records:
    username = record["username"]
    failed_attempts = record["failed_attempts"]
    threat_level = classify_threat_level(failed_attempts)
    report = {
        "username": username,
        "failed_attempts": failed_attempts,
        "threat_level": threat_level
    }
    security_reports.append(report)

print("Security Reports:", security_reports)

json_output = json.dumps(security_reports, indent=4)
print("JSON Output:\n", json_output)

with open("security_reports.json", "w") as json_file:
    json_file.write(json_output)

with open("security_reports.json", "r") as json_file:
    loaded_reports = json.load(json_file)
    print("Loaded Reports from JSON File:", loaded_reports)

high_risk_users = []
for report in loaded_reports:
    if report["threat_level"].upper()== "HIGH":
        high_risk_users.append(report)

print("High Risk Users:", high_risk_users)   

for report in loaded_reports:
    print(report["username"], ":", report["threat_level"])

for report in loaded_reports:
    if report["username"] == "admin":
        report["failed_attempts"] = 10
        report["threat_level"] = classify_threat_level(10)
print(loaded_reports)

high_risk_users = []

for report in loaded_reports:
    if report["threat_level"].upper() == "HIGH":
        high_risk_users.append(report)

print("High Risk Users:", high_risk_users)

security_alerts = []
for report in high_risk_users:
    alert = f"ALERT: User {report['username']} has {report['failed_attempts']} failed login attempts. Threat Level: {report['threat_level']}"
    security_alerts.append(alert)

print("Security Alerts:", security_alerts)

with open("security_alerts.json", "w") as alert_file:
    json.dump(security_alerts, alert_file, indent=4)

report = high_risk_users[0]

threat_analysis_input = {
    "username": report["username"],
    "failed_attempts": report["failed_attempts"],
    "threat_level": report["threat_level"]
}
print("Threat Analysis Input:", threat_analysis_input)

security_prompt = f"""
You are a cybersecurity analyst.

Username : {threat_analysis_input['username']}
Failed Attempts : {threat_analysis_input['failed_attempts']}
Threat Level : {threat_analysis_input['threat_level']}

Analyze this security event and explain:
1. What suspicious activity might be happpening?
2. What are the posssible security risks?
3. What defensive actions should be taken?
"""
print("Security Prompt for Analysis:", security_prompt)

response = client.responses.create(
    model = "gpt-4.1-mini",
    input = security_prompt
)

print("AI Security Analysis:")
print(response.output_text)

ai_analysis_report = {
    "username": threat_analysis_input["username"],
    "failed_attempts": threat_analysis_input["failed_attempts"],
    "threat_level": threat_analysis_input["threat_level"],
    "ai_analysis": response.output_text
}

print("AI Analysis Report:", ai_analysis_report)

with open("ai_analysis_report.json", "w") as analysis_file:
    json.dump(ai_analysis_report, analysis_file, indent=4)

with open("ai_analysis_report.json", "r") as file:
    saved_report = json.load(file)

print("Saved AI Report Username:", saved_report["username"])
print("Saved AI Analysis:", saved_report["ai_analysis"][:200])

security_intelligence_report = {
    "total_login_records": len(login_records),
    "suspicious_users": result,
    "high_risk_users": high_risk_users,
    "security_alerts": security_alerts,
    "ai_analysis_report": saved_report

}

print("Security Intelligence Report:", security_intelligence_report)

with open("security_intelligence_report.json", "w") as intelligence_file:
    json.dump(security_intelligence_report, intelligence_file, indent=4)

print("Security Intelligence Report Saved Succesfully!")

with open("security_intelligence_report.json", "r") as intelligence_file:
    loaded_intelligence_report = json.load(intelligence_file)

print("Loaded Security Intelligence Report:", "total_login_records:", loaded_intelligence_report["total_login_records"])
print("Loaded Security Intelligence Report:", "suspicious_users:", loaded_intelligence_report["suspicious_users"])

security_summary = {
    "total_login_records": loaded_intelligence_report["total_login_records"],
    "suspicious_users_count": len(loaded_intelligence_report["suspicious_users"]),
    "high_risk_users_count": len(loaded_intelligence_report["high_risk_users"]),
    "security_alerts_count": len(loaded_intelligence_report["security_alerts"])
}

print("Security Summary:", security_summary)

total_logins = security_summary["total_login_records"]
suspicious_users_count = security_summary["suspicious_users_count"]
suspicious_percentage = (suspicious_users_count / total_logins) * 100 if total_logins > 0 else 0
print(f"Percentage of Suspicious Users: {suspicious_percentage:.2f}%")

security_summary["suspicious_percentage"] = suspicious_percentage

print("Updated Security Summary:", security_summary)

with open("security_summary.json", "w") as summary_file:
    json.dump(security_summary, summary_file, indent=4)

print("Security Summary Saved Successfully!")

with open("security_summary.json", "r") as summary_file:
    loaded_security_summary = json.load(summary_file)

print("Login Records:", loaded_security_summary["total_login_records"])
print("Suspicious percentage:", loaded_security_summary["suspicious_percentage"])


print("=" * 50)
print("=" * 10 + " SENTINELAI SECURITY SUMMARY " + "=" * 10)
print("=" * 50)
print("Total Login Records:", loaded_security_summary["total_login_records"])
print("Suspicious Users Count:", loaded_security_summary["suspicious_users_count"])
print("High Risk Users Count:", loaded_security_summary["high_risk_users_count"])
print("total Security Alerts Count:", loaded_security_summary["security_alerts_count"])
print(f"Suspicious Percentage: {loaded_security_summary['suspicious_percentage']:.2f}%")
print("=" * 50)

class SecurityReport(BaseModel):
    username: str
    failed_attempts: int = Field(ge = 0)
    threat_level: str

validated_report = SecurityReport(username=report["username"], failed_attempts=report["failed_attempts"], threat_level=report["threat_level"])
print("Validated Security Report:", validated_report) 

try:
    invalid_report = SecurityReport(username = "admin", failed_attempts = "hello", threat_level = "High")
except ValidationError as e:
    print("Validation Error:", e)

validated_reports = []
for report in security_reports:
    validated_report = SecurityReport.model_validate(report)
    validated_reports.append(validated_report)

print("Validated Security Reports:", validated_reports)

validated_dicts = []
for validated_report in validated_reports:
    validated_dict = validated_report.model_dump()
    validated_dicts.append(validated_dict)
print("Validated Security Reports as Dicts:", validated_dicts)

with open("validated_security_reports.json", "w") as validated_file:
    json.dump(validated_dicts, validated_file, indent=4)
print("Validated Security Reports Saved Successfully!")

class AIThreatAnalysis(BaseModel):
    attack_type: str = Field(description="The suspected type of cybersecurity attack")
    risk_level: Literal["Low", "Medium", "High"] = Field(description="The severity level of the suspected cybersecurity threat")
    explanation: str = Field(description="Explain the suspected threat using the available security evidence without claiming an attack is confirmed")
    recommendation: str = Field(description="Suggest practical defensive actions to investigate and mitigate the suspected cybersecurity threat")

structured_response = client.responses.parse(
    model = "gpt-4.1-mini",
    input = security_prompt,
    text_format = AIThreatAnalysis,
)
print("Structured AI Threat Analysis:", structured_response.output_parsed)

parsed_analysis = structured_response.output_parsed
if parsed_analysis is not None:
    structured_analysis_dict = parsed_analysis.model_dump()

    with open("structured_ai_analysis.json", "w") as structured_file:
        json.dump(structured_analysis_dict, structured_file, indent=4)

    print("Structured AI Analysis Saved Successfully!")

else:
    print("No structured AI analysis was returned.")

with open("structured_ai_analysis.json", "r") as structured_file:
    loaded_structured_analysis = json.load(structured_file)
    security_intelligence_report["structured_ai_analysis"] = loaded_structured_analysis
    
with open("security_intelligence_report.json", "w") as intelligence_file:
    json.dump(security_intelligence_report, intelligence_file, indent=4)

print("Updated Security Intelligence Report Saved Successfully!")

try:
    test_analysis = AIThreatAnalysis(
        attack_type = "Brute Force",
        risk_level = "Critical",
        explanation = "Multiple failed login attempts",
        recommendation = "Enable MFA"
    )
except ValidationError as e:
    print("Validation Error in AI Threat Analysis:", e)

try:
    negative_test = SecurityReport(
        username = "admin",
        failed_attempts = -3,
        threat_level = "High"
    )
except ValidationError as e:
    print("Negative Attempts Validation Error:", e)


