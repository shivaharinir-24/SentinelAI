
# SentinelAI 2.0 — REST API Documentation

## 1. Overview

SentinelAI 2.0 is a Generative AI-Powered Cybersecurity
Threat Intelligence System designed to analyze suspicious
authentication events, generate contextual security
assessments, recommend mitigation strategies and maintain
historical security intelligence.

### Technology Stack

- Python
- Flask REST API
- Gunicorn
- LangGraph
- LangChain
- OpenAI
- Retrieval-Augmented Generation (RAG)
- ChromaDB
- Pydantic
- SQLite
- Streamlit
- Pandas
- Plotly
- Docker
- Docker Compose

### Core Capabilities

- Single security event analysis
- Batch security event processing
- Structured input validation
- RAG-powered threat intelligence
- AI-generated risk classification
- Automated human review escalation
- Persistent security report storage
- Historical report retrieval
- Report filtering and pagination
- Historical security analytics
- JSON and CSV report exports
- Containerized application architecture

---

## 2. API Configuration

### API Version

2.0

### Local Development Base URL

http://127.0.0.1:5000

### Docker Internal Base URL

http://backend:5000

### Streamlit Dashboard

http://localhost:8501

In the default Docker Compose configuration, the backend
API is accessible through the internal Docker network.

The backend port is not published directly to the host.

### Request Content Type

application/json

POST requests must use a JSON-compatible Content-Type.

### Maximum Request Size

1 MiB

### Maximum Batch Size

20 security records

### Authentication

Authentication is not implemented in this version.

The application is intended for local development and
controlled portfolio demonstrations.

---

## 3. API Endpoint Summary

| Method | Endpoint | Description |
|---|---|---|
| GET | / | Application information |
| GET | /health | API health check |
| POST | /api/analyze | Single event analysis |
| POST | /api/analyze/batch | Batch event analysis |
| GET | /api/reports | Historical reports |
| GET | /api/reports/{report_id} | Individual report |
| GET | /api/statistics | Database statistics |
| GET | /api/analytics | Historical analytics |

---

## 4. Application Information

### Method

GET

### Endpoint

/

### Description

Returns application information, version and status.

### Response Code

200 OK

### Example Response

```json
{
    "application": "SentinelAI",
    "version": "2.0",
    "description": "Generative AI-Powered Cybersecurity Threat Intelligence System",
    "status": "running"
}
```

---

## 5. Health Check

### Method

GET

### Endpoint

/health

### Description

Checks whether the Flask API is responding.

This endpoint is also used by the backend Docker
container health check.

### Response Code

200 OK

### Example Response

```json
{
    "service": "SentinelAI API",
    "status": "healthy"
}
```

### Limitations

The health endpoint is a basic liveness check.

It does not independently verify:

- OpenAI API availability
- OpenAI account balance
- ChromaDB retrieval functionality
- SQLite query functionality
- Complete AI workflow readiness

---

## 6. Single Security Event Analysis

### Method

POST

### Endpoint

/api/analyze

### Description

Analyzes an individual security event using the
LangGraph workflow and RAG-powered AI engine.

Successfully generated reports are stored in the
SQLite database.

### Example Request

```json
{
    "username": "admin",
    "failed_attempts": 10,
    "threat_level": "High"
}
```

### Request Fields

| Field | Type | Required | Constraints |
|---|---|---|---|
| username | String | Yes | 1-100 characters |
| failed_attempts | Integer | Yes | Non-negative |
| threat_level | String | Yes | Low, Medium or High |

### Example Successful Response

```json
{
    "status": "success",
    "message": "Security event analyzed successfully",
    "report": {
        "id": 1,
        "username": "admin",
        "failed_attempts": 10,
        "threat_level": "High",
        "ai_analysis": {
            "attack_type": "Suspected Brute Force",
            "risk_level": "High",
            "explanation": "Multiple failed login attempts may indicate suspicious authentication activity.",
            "recommendation": "Investigate authentication logs and enable MFA.",
            "retrieved_sources": [
                "brute_force.txt",
                "account_security.txt"
            ]
        },
        "escalation_required": true,
        "created_at": "2026-12-04T12:28:25.036Z"
    }
}
```

### Response Codes

- 200: Analysis and persistence successful
- 400: Invalid request or rejected security record
- 413: Request exceeds size limit
- 415: Unsupported media type
- 500: Processing or persistence failure

### Processing Workflow

1. Validate the incoming security record.
2. Generate a retrieval query.
3. Retrieve relevant cybersecurity knowledge.
4. Generate structured AI threat analysis.
5. Evaluate escalation requirements.
6. Generate the unified security report.
7. Store the report in SQLite.
8. Return the persisted report.

AI-generated content may vary between requests.

Report IDs and timestamps are generated by the
database and are not supplied by the client.

---

## 7. Batch Security Event Analysis

### Method

POST

### Endpoint

/api/analyze/batch

### Description

Processes multiple security events independently.

Each successfully analyzed event is stored in the
SQLite database.

Invalid records are rejected without preventing
the processing of other valid records.

### Maximum Batch Size

20 records

### Example Request

```json
{
    "records": [
        {
            "username": "admin",
            "failed_attempts": 10,
            "threat_level": "High"
        },
        {
            "username": "David",
            "failed_attempts": -5,
            "threat_level": "Low"
        }
    ]
}
```

### Example Response

```json
{
    "status": "partial_success",
    "summary": {
        "total_records": 2,
        "successful": 1,
        "rejected": 1,
        "failed": 0
    },
    "reports": [
        {
            "id": 2,
            "username": "admin",
            "failed_attempts": 10,
            "threat_level": "High",
            "ai_analysis": {
                "attack_type": "Suspected Brute Force",
                "risk_level": "High",
                "explanation": "Suspicious authentication activity.",
                "recommendation": "Investigate authentication logs.",
                "retrieved_sources": [
                    "brute_force.txt"
                ]
            },
            "escalation_required": true,
            "created_at": "2026-12-04T12:30:00.000Z"
        }
    ],
    "rejected_records": [
        {
            "index": 1,
            "reason": "Invalid security record"
        }
    ],
    "failed_records": []
}
```

### Batch Status Values

| Status | Meaning |
|---|---|
| success | All records processed successfully |
| partial_success | Some records processed successfully |
| unsuccessful | No records processed successfully |

### Record Outcome Categories

Successful:

Analysis completed and the persisted report was returned.

Rejected:

The security record failed input validation.

Failed:

The record encountered a processing or persistence error.

### Additional Notes

- Record indices start at zero.
- Batch processing is sequential.
- HTTP 200 indicates that the batch request was handled.
- Individual outcomes are represented in the summary.
- Invalid batch request structures return HTTP 400.
- Rejected records are not stored as security reports.
- A persistence confirmation failure does not guarantee
  that no database write occurred.

---

## 8. Retrieve Historical Security Reports

### Method

GET

### Endpoint

/api/reports

### Description

Retrieves previously stored security reports from
the SQLite database.

Supports filtering and pagination.

### Query Parameters

| Parameter | Type | Default | Constraints |
|---|---|---|---|
| limit | Integer | 100 | 1-500 |
| offset | Integer | 0 | Non-negative SQLite-compatible integer |
| risk_level | String | None | Low, Medium or High |
| username | String | None | Non-empty, maximum 100 characters |

### Example Requests

Retrieve the latest reports:

```text
GET /api/reports
```

Retrieve ten reports:

```text
GET /api/reports?limit=10&offset=0
```

Retrieve the next ten reports:

```text
GET /api/reports?limit=10&offset=10
```

Filter by AI-generated risk level:

```text
GET /api/reports?risk_level=High
```

Filter by username:

```text
GET /api/reports?username=admin
```

Combine filters:

```text
GET /api/reports?risk_level=High&username=admin&limit=10
```

### Example Response

```json
{
    "status": "success",
    "count": 1,
    "pagination": {
        "limit": 10,
        "offset": 0
    },
    "filters": {
        "risk_level": "High",
        "username": "admin"
    },
    "reports": [
        {
            "id": 1,
            "username": "admin",
            "failed_attempts": 10,
            "threat_level": "High",
            "ai_analysis": {
                "attack_type": "Suspected Brute Force",
                "risk_level": "High",
                "explanation": "Suspicious authentication activity.",
                "recommendation": "Enable MFA and investigate logs.",
                "retrieved_sources": [
                    "brute_force.txt"
                ]
            },
            "escalation_required": true,
            "created_at": "2026-12-04T12:28:25.036Z"
        }
    ]
}
```

### Additional Notes

- Reports are ordered by creation timestamp descending,
  followed by report ID descending.
- The count field represents the number of reports
  returned in the current response.
- Username filtering uses an exact match.
- Risk filtering uses the AI-generated risk level.
- Empty results return HTTP 200 with an empty reports list.
- Invalid query parameters return HTTP 400.

---

## 9. Retrieve an Individual Security Report

### Method

GET

### Endpoint

/api/reports/{report_id}

### Description

Retrieves a previously stored security report using
its unique database identifier.

### Example Request

```text
GET /api/reports/1
```

### Example Response

```json
{
    "status": "success",
    "report": {
        "id": 1,
        "username": "admin",
        "failed_attempts": 10,
        "threat_level": "High",
        "ai_analysis": {
            "attack_type": "Suspected Brute Force",
            "risk_level": "High",
            "explanation": "Suspicious authentication activity.",
            "recommendation": "Enable MFA.",
            "retrieved_sources": [
                "brute_force.txt"
            ]
        },
        "escalation_required": true,
        "created_at": "2026-12-04T12:28:25.036Z"
    }
}
```

### Response Codes

- 200: Report retrieved successfully
- 400: Invalid matched report identifier
- 404: Report or matching route not found
- 500: Internal database or processing failure

---

## 10. Database Statistics

### Method

GET

### Endpoint

/api/statistics

### Description

Returns aggregated statistics from all stored
security reports.

### Example Response

```json
{
    "status": "success",
    "statistics": {
        "total_reports": 5,
        "total_failed_attempts": 49,
        "high_risk_reports": 2,
        "medium_risk_reports": 2,
        "low_risk_reports": 1,
        "escalation_count": 3,
        "unique_users": 5
    }
}
```

### Statistics Fields

| Field | Description |
|---|---|
| total_reports | Number of stored security reports |
| total_failed_attempts | Sum of reported failed login attempts |
| high_risk_reports | Reports classified as High risk by AI |
| medium_risk_reports | Reports classified as Medium risk by AI |
| low_risk_reports | Reports classified as Low risk by AI |
| escalation_count | Reports requiring human review |
| unique_users | Number of distinct usernames |

### Important Notes

Statistics represent stored analysis records rather
than independently verified security incidents.

Repeated analysis of the same event creates separate
records and may increase aggregate counts.

Risk counts shown above are illustrative.

---

## 11. Historical Security Analytics

### Method

GET

### Endpoint

/api/analytics

### Description

Returns historical security intelligence and
aggregated analytics from the SQLite database.

### Query Parameters

| Parameter | Type | Default | Constraints |
|---|---|---|---|
| days | Integer | 30 | 1-365 |
| limit | Integer | 10 | 1-100 |

### Example Request

```text
GET /api/analytics?days=7&limit=5
```

### Analytics Components

- Risk distribution
- Escalation distribution
- Top risk users
- Daily security trends
- Attack classification distribution

### Response Structure

```text
status
parameters
    days
    limit
statistics
    total_reports
    total_failed_attempts
    high_risk_reports
    medium_risk_reports
    low_risk_reports
    escalation_count
    unique_users
analytics
    trend_period_days
    risk_distribution
    escalation_distribution
    top_risk_users
    daily_security_trends
    attack_distribution
```

### Risk Distribution Example

```json
[
    {
        "risk_level": "High",
        "report_count": 2
    },
    {
        "risk_level": "Medium",
        "report_count": 2
    },
    {
        "risk_level": "Low",
        "report_count": 1
    }
]
```

### Escalation Distribution Example

```json
[
    {
        "escalation_status": "Human Review Required",
        "report_count": 3
    },
    {
        "escalation_status": "Standard Handling",
        "report_count": 2
    },
    {
        "escalation_status": "Unknown",
        "report_count": 0
    }
]
```

### Top Risk Users Example

```json
[
    {
        "username": "admin",
        "total_reports": 1,
        "total_failed_attempts": 15,
        "high_risk_reports": 1,
        "escalation_count": 1
    }
]
```

### Daily Security Trends Example

```json
[
    {
        "date": "2026-12-04",
        "total_reports": 5,
        "total_failed_attempts": 49,
        "high_risk_reports": 2,
        "escalation_count": 3
    }
]
```

### Attack Distribution Example

```json
[
    {
        "attack_type": "Suspected Brute Force",
        "report_count": 2
    }
]
```

### Analytics Behavior

- The days parameter controls the daily trend period.
- Daily trends use UTC report creation dates.
- Dates without reports are included with zero counts.
- The limit parameter controls the number of top users
  and attack classifications returned.
- Summary statistics and distributions are all-time.
- Top users are primarily ranked by reported failed
  login attempts.
- Attack classifications represent AI-generated labels,
  not confirmed attack categories.
- Concurrent database writes may cause temporary
  differences between separately calculated aggregates.

### Response Codes

- 200: Analytics retrieved successfully
- 400: Invalid analytics parameters
- 500: Internal processing failure

---

## 12. Request Validation

SentinelAI uses Pydantic to validate security records.

| Field | Type | Required | Constraints |
|---|---|---|---|
| username | String | Yes | 1-100 characters |
| failed_attempts | Integer | Yes | Non-negative |
| threat_level | String | Yes | Low, Medium or High |

### Additional Validation Rules

- Unknown security record fields are rejected.
- Empty usernames are rejected.
- Leading and trailing string whitespace is stripped.
- Negative login counts are rejected.
- Decimal login counts are rejected.
- String login counts are rejected.
- Boolean login counts are rejected.
- Empty batch requests are rejected.
- Maximum batch size is 20 records.
- Maximum request size is 1 MiB.

### Invalid Request Example

```json
{
    "username": "admin",
    "failed_attempts": -5,
    "threat_level": "High"
}
```

This record is rejected because failed login attempts
cannot be negative.

---

## 13. HTTP Status Codes

| Code | Description |
|---|---|
| 200 | Request handled successfully |
| 400 | Invalid request, record or query parameters |
| 404 | Endpoint or requested report not found |
| 405 | HTTP method not allowed |
| 413 | Request exceeds maximum size |
| 415 | Unsupported media type |
| 500 | Internal processing or persistence failure |

### Error Handling

The API returns structured JSON responses for
application errors.

Depending on the endpoint, errors may contain a status,
message or record-specific failure reason.

Internal exception details should not be exposed
to API clients.

Batch processing errors are represented through
individual record outcomes whenever possible.

---

## 14. Threat Escalation Policy

Human review is required when:

- The initial threat level is High, OR
- The AI-generated risk level is High.

### Escalation Decision Table

| Initial Threat | AI Risk | Escalation |
|---|---|---|
| Low | Low | No |
| Low | Medium | No |
| Low | High | Yes |
| Medium | Low | No |
| Medium | Medium | No |
| Medium | High | Yes |
| High | Low | Yes |
| High | Medium | Yes |
| High | High | Yes |

### Important Notes

- AI risk classification is independent of the initial
  threat classification.
- Escalation indicates that human investigation is needed.
- Escalation does not confirm an attack.
- SentinelAI does not automatically block accounts.
- SentinelAI does not execute mitigation actions.
- Mitigation recommendations are advisory.

---

## 15. Persistent Database Storage

### Database Technology

SQLite

### Database Location

```text
database/sentinelai.db
```

### Docker Database Location

```text
/app/database/sentinelai.db
```

### Stored Report Information

- Unique report ID
- Username
- Failed login attempts
- Initial threat level
- AI-generated risk level
- Suspected attack classification
- AI-generated explanation
- Recommended mitigation actions
- Retrieved knowledge sources
- Escalation status
- UTC creation timestamp

### Database Features

- Automatic database initialization
- Persistent report storage
- Parameterized SQL queries
- Database constraints
- Indexed report retrieval
- Filtering and pagination
- Aggregated security statistics
- Historical analytics

### Docker Persistent Volumes

| Volume | Container Path | Purpose |
|---|---|---|
| sentinelai_database | /app/database | SQLite reports |
| sentinelai_vector_store | /app/vector_store | ChromaDB embeddings |
| sentinelai_logs | /app/logs | Application logs |

Docker Compose may prefix these volume names with
the project name.

Persistent volumes retain data when containers are
removed and recreated normally.

WARNING:

Running docker compose down -v removes the associated
named volumes and may permanently delete stored reports,
embeddings and logs.

---

## 16. Retrieval-Augmented Generation

SentinelAI uses a cybersecurity knowledge base to
provide contextual information during threat analysis.

### Knowledge Base

```text
knowledge_base/
```

### Knowledge Categories

- Brute force attacks
- Credential stuffing
- Password spraying
- Account security
- Incident response

### Embedding Model

text-embedding-3-small

### Vector Database

ChromaDB

### AI Analysis Model

gpt-4.1-mini

### Retrieval Workflow

1. Load cybersecurity knowledge documents.
2. Split documents into overlapping chunks.
3. Generate embeddings.
4. Store embeddings in ChromaDB.
5. Generate a security event retrieval query.
6. Retrieve relevant knowledge chunks.
7. Supply retrieved context to the AI engine.
8. Generate structured threat intelligence.

### Incremental Indexing

SentinelAI generates deterministic chunk identifiers.

Unchanged knowledge chunks can reuse existing embeddings.

New chunks are indexed and outdated chunks are removed
during vector store rebuilding.

This reduces unnecessary embedding requests.

A change to the embedding model may require rebuilding
the vector collection.

Retrieved sources provide context and do not independently
confirm that a security attack has occurred.

---

## 17. Report Export Functionality

Report exports are generated through the Streamlit
frontend rather than dedicated REST export endpoints.

### Supported Formats

- Individual security report JSON
- Complete batch analysis JSON
- Security report CSV
- Historical report JSON
- Historical report CSV

### CSV Columns

| Column | Description |
|---|---|
| report_id | Unique database report identifier |
| created_at_utc | Report creation timestamp |
| username | Account identifier |
| failed_attempts | Reported failed login attempts |
| initial_threat_level | Client-provided threat level |
| ai_risk_level | AI-generated risk classification |
| attack_type | Suspected attack classification |
| explanation | AI-generated explanation |
| recommendation | Recommended mitigation actions |
| escalation_required | Human review status |
| retrieved_sources | Retrieved knowledge filenames |

### Export Features

- UTF-8 JSON encoding
- UTF-8 BOM CSV encoding
- Timestamp-based filenames
- CSV formula injection mitigation
- Backward compatibility with older report structures
- Report identifiers and UTC timestamps

Historical page exports apply to the reports currently
retrieved and displayed by the frontend.

Downloaded reports may contain sensitive security
information and should be handled appropriately.

---

## 18. Local Development Setup

### Prerequisites

- Python 3.14
- pip
- OpenAI API key
- Installed project dependencies

### Install Dependencies

```powershell
py -m pip install -r requirements.txt
```

### Configure Environment Variables

Create a local .env file using .env.example as a template.

Set OPENAI_API_KEY to a valid API key.

Never commit the actual .env file to version control.

For local development, use the local backend URL:

```text
SENTINELAI_API_URL=http://127.0.0.1:5000
```

### Initialize the Vector Database

```powershell
py build_vector_store.py
```

### Start the Flask API

```powershell
py app.py
```

### Start the Streamlit Dashboard

Open a separate terminal:

```powershell
py -m streamlit run dashboard.py
```

### Local URLs

Backend:

http://127.0.0.1:5000

Frontend:

http://localhost:8501

Live AI analysis requires valid OpenAI credentials,
network connectivity and an initialized vector store.

---

## 19. Docker Deployment

### Prerequisites

- Docker Desktop or Docker Engine
- Docker Compose
- Configured .env file

### Build Docker Images

```powershell
docker compose build
```

### Initialize the Persistent Vector Database

```powershell
docker compose run --rm --no-deps backend python build_vector_store.py
```

### Start the Application

```powershell
docker compose up -d
```

### Verify Container Status

```powershell
docker compose ps
```

### Access the Dashboard

http://localhost:8501

### View Backend Logs

```powershell
docker compose logs backend
```

### View Frontend Logs

```powershell
docker compose logs frontend
```

### Stop and Remove Containers

```powershell
docker compose down
```

### Restart the Application

```powershell
docker compose up -d
```

### Docker Architecture

```text
User Browser
     |
     v
Streamlit Frontend
     |
     v
Internal Docker Network
     |
     v
Gunicorn / Flask Backend
     |
     v
LangGraph AI Workflow
     |
     +----> ChromaDB
     |
     +----> OpenAI
     |
     +----> SQLite
```

### Container Security Features

- Non-root application users
- Internal backend networking
- Loopback-only frontend port binding
- Environment-based credential configuration
- Restricted Docker build context
- Container health checks
- Persistent named volumes

These controls improve local deployment security
but do not make the application production-ready.

---

## 20. API Testing Examples

### Local Health Check

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:5000/health"
```

### Local Statistics Request

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/statistics"
```

### Local Historical Reports Request

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/reports?limit=10"
```

### Docker Health Check

```powershell
docker compose exec frontend python -c "import requests; r = requests.get('http://backend:5000/health', timeout=5); print(r.json()); r.raise_for_status()"
```

### Docker Statistics Request

```powershell
docker compose exec frontend python -c "import requests; r = requests.get('http://backend:5000/api/statistics', timeout=5); print(r.json()); r.raise_for_status()"
```

### Docker Analytics Request

```powershell
docker compose exec frontend python -c "import requests; r = requests.get('http://backend:5000/api/analytics?days=30&limit=10', timeout=15); print(r.json()); r.raise_for_status()"
```

These read-only requests do not trigger new AI analyses.

---

## 21. Automated Regression Testing

### Run the Regression Suite

```powershell
py -m unittest test_api test_database test_integration test_report_exporter -v
```

### Regression Test Summary

| Test Module | Tests |
|---|---|
| test_api | 14 |
| test_database | 12 |
| test_integration | 20 |
| test_report_exporter | 14 |
| Total | 60 |

### Latest Reported Test Result

60/60 tests passed during local development.

### Test Coverage Areas

- API request validation
- Successful security analysis
- Invalid security records
- Malformed JSON handling
- Batch processing
- HTTP error handling
- Request size restrictions
- Simulated workflow failures
- SQLite database initialization
- Report insertion and retrieval
- Report filtering and pagination
- Database statistics
- Historical analytics
- Database persistence
- Parameterized query behavior
- JSON export functionality
- CSV export functionality
- Report metadata preservation
- CSV formula injection mitigation

### Testing Safety

The designated regression suite uses mocked AI
workflows where required and temporary databases.

It does not require paid OpenAI analysis calls.

Other experimental or live AI test scripts may
require OpenAI credentials and incur API charges.

---

## 22. Security Considerations

### Implemented Security Measures

- Structured input validation
- Strict integer validation
- Request size limits
- Batch size limits
- Parameterized SQL queries
- Database constraints
- Environment-based credential management
- Git ignore configuration
- Docker ignore configuration
- Non-root Docker containers
- Internal backend networking
- CSV formula injection mitigation
- Human review escalation
- Structured error handling

### Required Before Production Deployment

- API authentication
- Authorization and role-based access control
- HTTPS and TLS termination
- API rate limiting
- Secure secrets management
- Data encryption where appropriate
- Data retention and deletion policies
- Security monitoring and alerting
- Backup and recovery procedures
- Dependency vulnerability scanning
- Comprehensive AI security evaluation
- Privacy and compliance review

---

## 23. Current Limitations

SentinelAI 2.0 is a functional portfolio-grade MVP.

Current limitations include:

- No API authentication or authorization
- No application-level rate limiting
- Sequential batch processing
- SQLite-based local storage
- Limited cybersecurity knowledge base
- Dependence on external OpenAI services
- Client-provided initial threat classification
- Limited security event context
- No direct integration with enterprise SIEM platforms
- No automatic execution of mitigation actions
- No event deduplication or idempotency mechanism
- No guaranteed confirmation of attack classifications
- AI assessments require human verification
- Repeated analyses may inflate aggregate statistics
- Historical dates represent report creation dates
  rather than original attack timestamps
- No dedicated API endpoint for deleting reports
- No dedicated REST report export endpoints
- Basic liveness health checks

Failed processing or persistence confirmation may
require separate investigation.

The application is not intended to replace professional
security analysts or production cybersecurity platforms.

---

## 24. Future Enhancements

Potential future development includes:

- Hybrid RAG retrieval
- Retrieval reranking
- GraphRAG
- Advanced AI evaluation
- Prompt injection defenses
- LangSmith observability
- Automated security monitoring
- PostgreSQL migration
- Redis-based caching
- Asynchronous batch processing
- Enterprise SIEM integration
- Authentication and authorization
- Advanced threat correlation
- Cloud deployment
- Continuous integration and deployment

These features are planned enhancements and are not
represented as completed capabilities in version 2.0.

---

## 25. Responsible AI Disclaimer

SentinelAI generates advisory cybersecurity intelligence
using artificial intelligence and retrieved knowledge.

AI-generated risk classifications, explanations and
recommendations may be incomplete or inaccurate.

Retrieved knowledge sources do not establish that a
security incident has occurred.

All security assessments should be reviewed by qualified
human personnel before operational decisions are made.

---

**Project:** SentinelAI 2.0

**Category:** Generative AI and Cybersecurity

**Architecture:** RAG, Agentic AI, REST API,
Persistent Storage and Containerized Deployment

**Status:** Functional MVP
