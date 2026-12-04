from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
import json
from security_models import SecurityReport
from pydantic import ValidationError
from security_models import AIThreatAnalysis
from security_models import UnifiedSecurityReport
llm = ChatOpenAI(
    model = "gpt-4.1-mini",
    temperature = 0
)

structured_llm = llm.with_structured_output(AIThreatAnalysis)
structured_prompt = (
    "Analyze suspicious login activity for user admin. "
    "There were 10 failed login attempts and the initial threat level is High. "
    "Identify the suspected attack type based on the available evidence. "
    "Assess the risk level as Low, Medium, or High. "
    "Explain why this activity may indicate a cybersecurity threat. "
    "Recommend practical defensive actions to investigate and mitigate the threat. "
    "Do not claim that an attack is confirmed without sufficient evidence."
)

structured_response = structured_llm.invoke(structured_prompt)
print(structured_response)

print("Attack Type:", structured_response.attack_type)
print("Risk Level:", structured_response.risk_level)
print("Explanation:", structured_response.explanation)
print("Recommendation:", structured_response.recommendation)

structured_data = structured_response.model_dump()
print("Structured Data:", structured_data)
print("Data Type:", type(structured_data))

with open("structured_threat_analysis.json", "w", encoding="utf-8") as f:
    json.dump(structured_data, f, indent=4, ensure_ascii=False)

with open("structured_threat_analysis.json", "r", encoding="utf-8") as f:
    saved_analysis = json.load(f)
print("Saved Attack Type:", saved_analysis["attack_type"])
print("Saved Risk Level:", saved_analysis["risk_level"])


response = llm.invoke("Explain brute force attacks in one simple sentence.")
print(response.content)

security_template = ChatPromptTemplate.from_template(
    "Analyze suspicious login activity for user {username}."
    "The number of failed login attempts is {failed_attempts}."
    "The threat level is assessed as {threat_level}."
    "What are the possible security risks and also provide defensive recommendations?"

)

formatted_prompt = security_template.invoke({

    "username": "admin",
    "failed_attempts": 10,
    "threat_level": "High"
})
print(formatted_prompt)

analysis_response = llm.invoke(formatted_prompt)
print(analysis_response.content)

username = "admin"
failed_attempts = 10
threat_level = "High"
security_prompt = f"Analyze suspicious login activity for user {username}, who has had {failed_attempts} failed login attempts, and assess the threat level as {threat_level}. Provide recommendations for improving security."

security_response = llm.invoke(security_prompt)
print(security_response.content)

security_chain = security_template | llm
print(security_chain)

chain_response = security_chain.invoke({
    "username": "Alice",
    "failed_attempts": 4,
    "threat_level": "Medium"
})
print(chain_response.content)

security_records = [
    {
        "username": "admin",
        "failed_attempts": 10,
        "threat_level": "High"
    },
    {
        "username": "Alice",
        "failed_attempts": 4,
        "threat_level": "Medium"
    }
]

for record in security_records:
    ai_analysis = security_chain.invoke(record)
    print(f"Analyzing security record for user: {record['username']}")
    print(f"Threat Level: {record['threat_level']}")
    print(f"AI Analysis: {ai_analysis.content}")

security_result = {
    "username": "admin",
    "failed_attempts": 10,
    "threat_level": "High",
    "ai_analysis": "Possible brute force attack detected."
}
print(f"Security Result: {security_result}")

security_results = []
security_results.append(security_result)

Alice_result = {
    "username": "Alice",
    "failed_attempts": 4,
    "threat_level": "Medium",
    "ai_analysis": "Multiple failed login attempts detected."
}

security_results.append(Alice_result)
print(f"Security Results: {security_results}")

automated_results = []
for record in security_records:
    result = {
        "username": record["username"],
        "failed_attempts": record["failed_attempts"],
        "threat_level": record["threat_level"],
        "ai_analysis": security_chain.invoke(record).content
    }
    automated_results.append(result)
print(f"Automated Results: {automated_results}")

with open("langchain_security_results.json", "w", encoding="utf-8") as f:
    json.dump(automated_results, f, indent=4, ensure_ascii=False)

with open("langchain_security_results.json", "r", encoding="utf-8") as f:
    loaded_results = json.load(f)
    print(f"Total Loaded Results: {len(loaded_results)}")
    print(f"Data Type of Loaded Results: {type(loaded_results)}")
    print(f" The first record in loaded results: {loaded_results[0]["username"]}")

print("Data type:", type(loaded_results))
print("Loaded data:", loaded_results)
print("First item:", loaded_results[0] if isinstance(loaded_results, list) else "Not a list")

validated_results = []
for record in loaded_results:
    validated_record = SecurityReport.model_validate(record)
    validated_results.append(validated_record)

print(f"Validated Results: {validated_results}")

invalid_record = {
    "username": "David",
    "failed_attempts": -5,
    "threat_level": "Low"
}

try:
    validated = SecurityReport.model_validate(invalid_record)
    print(f"Validated Record: {validated}")
except ValidationError as e:
    print(f"Validation Error: {e}")

test_records = [{
    "username": "admin",
    "failed_attempts": 10,
    "threat_level": "High"
},
{
    "username": "Alice",
    "failed_attempts": 4,
    "threat_level": "Medium"
},
{
    "username": "David",
    "failed_attempts": -5,
    "threat_level": "Low"
},
{
    "username": "John",
    "failed_attempts": 2,
    "threat_level": "Low"
},
{
    "username": "Sarah",
    "failed_attempts": -3,
    "threat_level": "Medium"
}
]

print("Total test records:", len(test_records))

valid_records = []
invalid_records = []
for record in test_records:
    try:
        validated = SecurityReport.model_validate(record)
        valid_records.append(validated)
    except ValidationError as e:
        invalid_records.append(record)
        print(f"Invalid record: {record}, Error: {e}")

print("Valid records:", len(valid_records))
print("Invalid records:", len(invalid_records))

for record in valid_records:
    print(f"Username: {record.username}")
    print(f"Failed Attempts: {record.failed_attempts}")
    print(f"Threat Level: {record.threat_level}")

clean_records = []
for record in valid_records:
    clean_record = record.model_dump()
    clean_records.append(clean_record)
print("Clean records:", clean_records)

with open("valid_security_records.json", "w", encoding="utf-8") as f:
    json.dump(clean_records, f, indent=4, ensure_ascii=False)

with open("valid_security_records.json", "r", encoding="utf-8") as f:
    saved_records = json.load(f)
print("Total Saved records:", len(saved_records))

original_record = {
    "username": "admin",
    "failed_attempts": 10,
    "threat_level": "High"

}
print("Original Security Record:", original_record)

with open("structured_threat_analysis.json", "r", encoding = "utf-8") as f:
    ai_analysis = json.load(f)

print("AI Threat Analysis:", ai_analysis)

unified_report = {
    **original_record,
    "ai_analysis": ai_analysis


}
print("Unified Intelligence Report:", unified_report)

validated_unified_report = UnifiedSecurityReport.model_validate(unified_report)

print("Validated Unified Report:", validated_unified_report)
print("Data Type:", type(validated_unified_report))

print("Username:", validated_unified_report.username)
print("Failed Attempts:", validated_unified_report.failed_attempts)
print("Threat Level:", validated_unified_report.threat_level)

print("Attack Type:", validated_unified_report.ai_analysis.attack_type)
print("Risk Level:", validated_unified_report.ai_analysis.risk_level)
print("Explanation:", validated_unified_report.ai_analysis.explanation)
print("Recommendation:", validated_unified_report.ai_analysis.recommendation)

invalid_unified_report = {
    **unified_report,
    "ai_analysis": {
        **ai_analysis,
        "risk_level": "Critical"
    }
}

try:
    invalid_validated_report = UnifiedSecurityReport.model_validate(invalid_unified_report)
    print("Validation Successful:", invalid_validated_report)

except ValidationError as e:
    print("Validation Failed:", e)

final_report = validated_unified_report.model_dump()

with open("unified_security_report.json", "w", encoding="utf-8") as f:
    json.dump(final_report, f, indent=4, ensure_ascii=False)

print("Unified Security Report saved successfully.")

with open("unified_security_report.json", "r", encoding="utf-8") as f:
    saved_report = json.load(f)

print("Username:", saved_report["username"])
print("Failed Attempts:", saved_report["failed_attempts"])
print("Threat Level:", saved_report["threat_level"])
print("Attack Type:", saved_report["ai_analysis"]["attack_type"])
print("AI Risk Level:", saved_report["ai_analysis"]["risk_level"])