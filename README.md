
## Application Screenshots

[![CI Pipeline](https://github.com/shivaharinir-24/SentinelAI/actions/workflows/ci.yml/badge.svg)](https://github.com/shivaharinir-24/SentinelAI/actions/workflows/ci.yml)

### 1. Overview Dashboard

Centralized dashboard displaying system capabilities,
application status and security intelligence features.

![Overview Dashboard](screenshots/01_overview.png)

### 2. Single Event Analysis

AI-powered security event analysis with contextual
threat classification and mitigation recommendations.

![Single Event Analysis](screenshots/02_single_analysis.png)

### 3. Batch Security Analysis

CSV-based security event processing with structured
validation and individual processing outcomes.

![Batch Analysis](screenshots/03_batch_analysis.png)

### 4. Historical Risk Analytics

Interactive security visualizations, risk distributions,
escalation metrics and historical security trends.

![Risk Analytics](screenshots/04_risk_analytics.png)

### 5. Historical Security Reports

Persistent security intelligence with report filtering,
pagination and individual report retrieval.

![Historical Reports](screenshots/05_historical_reports.png)

### 6. Security Report Exports

Downloadable JSON and CSV security reports for
further investigation and analysis.

![Security Reports](screenshots/06_report_exports.png)

### 7. About SentinelAI

System architecture, technology stack, capabilities
and responsible AI considerations.

![About SentinelAI](screenshots/07_about.png)

---



# SentinelAI 2.0

### Generative AI-Powered Cybersecurity Threat Intelligence System

![Python](https://img.shields.io/badge/Python-3.14-blue)
![Flask](https://img.shields.io/badge/Backend-Flask-green)
![LangGraph](https://img.shields.io/badge/Agent-LangGraph-orange)
![LangChain](https://img.shields.io/badge/Framework-LangChain-purple)
![OpenAI](https://img.shields.io/badge/AI-OpenAI-black)
![ChromaDB](https://img.shields.io/badge/VectorDB-ChromaDB-red)
![SQLite](https://img.shields.io/badge/Database-SQLite-blue)
![Streamlit](https://img.shields.io/badge/Frontend-Streamlit-red)
![Docker](https://img.shields.io/badge/Deployment-Docker-blue)
![Status](https://img.shields.io/badge/Status-Functional_MVP-green)

## Overview

SentinelAI 2.0 is an AI-powered cybersecurity threat
intelligence platform that analyzes suspicious authentication
events, retrieves relevant cybersecurity knowledge, generates
structured risk assessments and recommends mitigation strategies.

The system combines Generative AI, Retrieval-Augmented
Generation (RAG), agentic workflows, REST APIs, persistent
database storage and interactive security analytics within
a containerized application architecture.

SentinelAI assists security analysts in investigating
potential authentication threats while maintaining human
oversight over security decisions.

---

## Problem Statement

Security teams frequently encounter large volumes of
authentication events that require investigation.

Traditional rule-based systems may identify suspicious
activity but often lack contextual explanations and
actionable mitigation recommendations.

SentinelAI explores how Generative AI and knowledge
retrieval can support:

- Context-aware security event analysis
- Structured threat classification
- Explainable risk assessments
- Security investigation prioritization
- Historical security intelligence
- Human-in-the-loop decision support

---

## Key Features

### AI-Powered Threat Intelligence

- Context-aware security event analysis
- Independent AI-generated risk classification
- Suspected attack classification
- Explainable threat assessments
- Recommended mitigation strategies
- Structured AI responses using Pydantic

### Retrieval-Augmented Generation

- Cybersecurity knowledge base
- Document chunking with overlap
- OpenAI text embeddings
- ChromaDB persistent vector storage
- Semantic similarity retrieval
- Source attribution
- Incremental knowledge base indexing
- Reuse of unchanged embeddings

### Agentic AI Workflow

- LangGraph-based workflow orchestration
- Structured security record validation
- Conditional workflow routing
- Knowledge retrieval
- AI threat analysis
- Human review escalation
- Unified security report generation
- Workflow failure handling

### Backend Engineering

- Flask REST API
- Gunicorn application server
- Eight REST API endpoints
- Single event analysis
- Batch processing of up to 20 records
- Request validation and size limits
- Structured error responses
- Application logging

### Persistent Security Intelligence

- SQLite database
- Automatic database initialization
- Unique security report identifiers
- UTC creation timestamps
- Historical report retrieval
- Username and risk-level filtering
- Pagination
- Parameterized SQL queries
- Indexed database retrieval

### Interactive Dashboard

- Streamlit-based user interface
- Single event analysis
- CSV-based batch processing
- Historical security reports
- Risk distribution visualizations
- Escalation analytics
- Daily security trends
- Top risk users
- Attack classification distribution
- JSON and CSV report downloads

### Containerization

- Separate backend and frontend Docker images
- Docker Compose orchestration
- Internal container networking
- Non-root application users
- Container health checks
- Persistent Docker volumes
- Environment-based configuration
- Restricted Docker build context

---

## System Architecture

```mermaid
flowchart TD
    A[User Browser] --> B[Streamlit Dashboard]
    B --> C[Flask REST API]
    C --> D[LangGraph Agent]
    D --> E[Pydantic Validation]
    E --> F{Valid Record?}
    F -->|No| G[Reject Record]
    F -->|Yes| H[RAG Retrieval]
    H --> I[(ChromaDB)]
    I --> J[Retrieved Knowledge]
    J --> K[OpenAI Threat Analysis]
    K --> L{Escalation Required?}
    L -->|Yes| M[Human Review Flag]
    L -->|No| N[Standard Handling]
    M --> O[Unified Security Report]
    N --> O
    O --> P[(SQLite Database)]
    P --> Q[Historical Reports API]
    P --> R[Analytics API]
    Q --> B
    R --> B
    B --> S[JSON and CSV Export]
```

---

## Technology Stack

| Layer | Technologies |
|---|---|
| Programming Language | Python |
| Generative AI | OpenAI GPT-4.1 mini |
| Embeddings | text-embedding-3-small |
| LLM Framework | LangChain |
| Agent Orchestration | LangGraph |
| Vector Database | ChromaDB |
| Structured Validation | Pydantic |
| Backend | Flask |
| Application Server | Gunicorn |
| Relational Database | SQLite |
| Frontend | Streamlit |
| Data Processing | Pandas |
| Visualization | Plotly |
| Containerization | Docker |
| Container Orchestration | Docker Compose |
| Testing | Python unittest |
| Version Control | Git |

---

## AI Analysis Workflow

1. Receive a security event.
2. Validate the input using Pydantic.
3. Generate a cybersecurity retrieval query.
4. Retrieve relevant knowledge from ChromaDB.
5. Generate structured AI threat analysis.
6. Evaluate human review requirements.
7. Construct a unified security report.
8. Persist the report in SQLite.
9. Return the stored report through the REST API.
10. Display results through the Streamlit dashboard.

---

## Cybersecurity Knowledge Base

The current knowledge base contains documents covering:

- Brute force attacks
- Credential stuffing
- Password spraying
- Account security
- Incident response

Documents are divided into overlapping chunks and
indexed using OpenAI embeddings.

Deterministic chunk identifiers support incremental
indexing and reuse of unchanged embeddings.

---

## Example Security Event

```json
{
    "username": "docker_test_admin",
    "failed_attempts": 15,
    "threat_level": "High"
}
```

### Example Analysis

| Attribute | Result |
|---|---|
| Initial Threat Level | High |
| AI Risk Level | Medium |
| Suspected Attack | Brute Force or Credential Stuffing |
| Escalation | Human Review Required |
| Database Persistence | Successful |

### Example Mitigation Recommendations

- Implement multi-factor authentication.
- Apply authentication rate limiting.
- Investigate authentication logs.
- Review suspicious source IP addresses.
- Gather additional contextual evidence.

Failed login attempts alone do not establish that
an attack or account compromise has occurred.

AI-generated assessments may vary between requests.

---

## Threat Escalation Policy

Human review is required when either:

- The initial threat level is High.
- The AI-generated risk level is High.

SentinelAI does not automatically block accounts
or execute mitigation actions.

---

## REST API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Application information |
| GET | `/health` | API liveness check |
| POST | `/api/analyze` | Single event analysis |
| POST | `/api/analyze/batch` | Batch analysis |
| GET | `/api/reports` | Historical reports |
| GET | `/api/reports/{id}` | Individual report |
| GET | `/api/statistics` | Database statistics |
| GET | `/api/analytics` | Historical analytics |

For complete request examples, response schemas,
validation rules and error handling, refer to:

[API Documentation](API_DOCUMENTATION.md)

---

## Project Structure

```text
SentinelAI/
│
├── agent_graph.py
├── agent_nodes.py
├── agent_state.py
├── ai_engine.py
├── rag_engine.py
├── build_vector_store.py
│
├── app.py
├── app_config.py
├── wsgi.py
├── history_routes.py
│
├── database.py
├── database_operations.py
├── historical_analytics.py
│
├── security_models.py
├── security_validator.py
├── report_generator.py
├── report_exporter.py
├── pipeline.py
├── logger_config.py
│
├── dashboard.py
├── dashboard_styles.py
├── analytics_interface.py
├── history_interface.py
├── report_interface.py
├── security_analytics.py
│
├── knowledge_base/
├── experiments/
├── .streamlit/
│   └── config.toml
│
├── test_api.py
├── test_database.py
├── test_integration.py
├── test_report_exporter.py
│
├── Dockerfile.backend
├── Dockerfile.frontend
├── docker-compose.yml
├── requirements.txt
├── sample_security_events.csv
│
├── .env.example
├── .gitignore
├── .dockerignore
├── API_DOCUMENTATION.md
└── README.md
```

Additional experimental and development test scripts
are not shown in this simplified structure.

Runtime databases, vector stores, logs and credentials
are excluded from version control.

---

## Getting Started

### Prerequisites

- Docker Desktop or Docker Engine
- Docker Compose
- OpenAI API key
- Git

### Step 1: Configure Environment Variables

Copy the environment template:

```powershell
Copy-Item .env.example .env
```

Open `.env` and replace the placeholder with a
valid OpenAI API key.

Never commit the actual `.env` file.

### Step 2: Build Docker Images

```powershell
docker compose build
```

### Step 3: Initialize the Vector Database

```powershell
docker compose run --rm --no-deps backend python build_vector_store.py
```

This step may incur OpenAI embedding charges.

### Step 4: Start SentinelAI

```powershell
docker compose up -d
```

### Step 5: Verify Container Health

```powershell
docker compose ps
```

### Step 6: Access the Dashboard

Open:

http://localhost:8501

The backend API is available internally at:

http://backend:5000

Live AI analysis requires a valid OpenAI API key
and may incur API charges.

---

## Docker Architecture

```mermaid
flowchart TD
    U[User Browser] -->|localhost:8501| F[Streamlit Container]
    F -->|Internal Network| B[Gunicorn and Flask Container]
    B --> O[OpenAI API]
    B --> D[(SQLite Volume)]
    B --> V[(ChromaDB Volume)]
    B --> L[(Logs Volume)]
```

### Persistent Volumes

| Volume | Purpose |
|---|---|
| sentinelai_database | Security reports |
| sentinelai_vector_store | Knowledge embeddings |
| sentinelai_logs | Application logs |

Persistent volumes retain application data when
containers are removed and recreated normally.

To stop the application:

```powershell
docker compose down
```

To restart:

```powershell
docker compose up -d
```

Do not use `docker compose down -v` unless you
intentionally want to delete persistent data.

---

## Automated Testing

SentinelAI includes a designated automated
regression test suite.

| Test Suite | Tests |
|---|---:|
| API Tests | 14 |
| Database Tests | 12 |
| Integration Tests | 20 |
| Report Export Tests | 14 |
| Total | 60 |

Latest reported local regression result:

**60/60 tests passed**

### Run Tests

Install dependencies:

```powershell
py -m pip install -r requirements.txt
```

Execute:

```powershell
py -m unittest test_api test_database test_integration test_report_exporter -v
```

The designated regression suite uses mocked AI
workflows where required and temporary databases.

It does not require paid AI analysis calls.

Other experimental or live integration scripts
may require API credentials.

---

## Verified Engineering Milestones

- Structured security record validation
- RAG knowledge retrieval
- Structured AI threat analysis
- LangGraph conditional routing
- REST API request handling
- Batch processing and error isolation
- SQLite database persistence
- Historical report filtering
- Historical analytics
- JSON and CSV exports
- CSV formula injection mitigation
- Docker container networking
- Container health checks
- Incremental vector indexing
- Database persistence after container recreation
- Vector persistence after container recreation
- Automated regression testing

---

## Security Considerations

Implemented safeguards include:

- Environment-based credential management
- Structured input validation
- Request and batch size limits
- Parameterized SQL queries
- Database constraints
- Non-root Docker containers
- Internal backend networking
- Loopback-only frontend port binding
- CSV formula injection mitigation
- Human review escalation
- Structured error handling

The application is intended for controlled local
demonstrations and development.

Authentication, authorization, rate limiting,
secure public deployment and additional security
hardening are required before production use.

---

## Current Limitations

- Limited authentication event context
- Limited cybersecurity knowledge base
- Dependence on external AI services
- Sequential batch processing
- SQLite-based storage
- No API authentication
- No application-level rate limiting
- No enterprise SIEM integration
- No automatic mitigation execution
- No event deduplication
- AI-generated classifications require human review

Historical analytics represent stored analysis
records rather than independently verified incidents.

---

## Development Roadmap

### SentinelAI 2.0

- [x] Python security event processing
- [x] Structured data validation
- [x] OpenAI integration
- [x] LangChain integration
- [x] Retrieval-Augmented Generation
- [x] ChromaDB vector storage
- [x] LangGraph agent orchestration
- [x] Flask REST API
- [x] Streamlit dashboard
- [x] SQLite persistent storage
- [x] Historical security analytics
- [x] Report export functionality
- [x] Automated regression tests
- [x] Docker containerization
- [x] API documentation
- [ ] GitHub Actions CI/CD
- [ ] Cloud deployment

### Future Enhancements — SentinelAI 3.0

- [ ] Hybrid RAG retrieval
- [ ] Retrieval reranking
- [ ] GraphRAG
- [ ] LangSmith observability
- [ ] Advanced RAG evaluation
- [ ] AI guardrails
- [ ] PostgreSQL integration
- [ ] Redis caching
- [ ] Asynchronous processing
- [ ] Authentication and authorization
- [ ] Enterprise SIEM integration
- [ ] Advanced threat correlation

---

## Skills Demonstrated

### Artificial Intelligence

Generative AI, LLM integration, RAG, embeddings,
semantic retrieval, structured AI outputs, agentic
workflows and prompt engineering.

### Software Engineering

Python, REST API development, modular architecture,
data validation, error handling, logging and
automated testing.

### Data Engineering and Analytics

SQLite, SQL queries, persistent storage, data
aggregation, Pandas and interactive visualization.

### Cloud and DevOps

Docker, Docker Compose, container networking,
environment configuration, persistent volumes
and container health monitoring.

### Cybersecurity

Authentication threat analysis, risk assessment,
security knowledge retrieval, mitigation
recommendations and human review escalation.

---

## Responsible AI Disclaimer

SentinelAI is an educational and portfolio-grade
cybersecurity decision-support application.

AI-generated assessments may be incomplete or
inaccurate and should not be treated as confirmed
security incidents.

All operational security decisions require
appropriate human investigation and verification.

---

## Author

**Shiva Harini Rajkumar**

AI/ML and Generative AI Engineering

[LinkedIn](https://www.linkedin.com/in/shiva-harini-rajkumar-6394b2352)

---

**SentinelAI 2.0 — Combining Generative AI, Cybersecurity
Intelligence and Modern Software Engineering.**
