import csv
import io

import streamlit as st
import requests
import pandas as pd

from security_analytics import display_security_analytics
from report_interface import display_reports_page
from dashboard_styles import apply_dashboard_styles
from history_interface import display_history_page
from analytics_interface import display_historical_analytics


# ==================================================
# APPLICATION CONFIGURATION
# ==================================================

from app_config import API_BASE_URL

MAX_BATCH_SIZE = 20

MAX_FILE_SIZE = 1024 * 1024


st.set_page_config(
    page_title="SentinelAI 2.0",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

apply_dashboard_styles()


# ==================================================
# BACKEND HEALTH CHECK
# ==================================================

def check_backend_health():

    try:

        response = requests.get(
            f"{API_BASE_URL}/health",
            timeout=5
        )

        result = response.json()

        return (
            response.status_code == 200
            and isinstance(result, dict)
            and result.get("status") == "healthy"
        )

    except (requests.RequestException, ValueError):

        return False


# ==================================================
# API COMMUNICATION
# ==================================================

def send_api_request(endpoint, payload, timeout):

    try:

        response = requests.post(
            f"{API_BASE_URL}{endpoint}",
            json=payload,
            timeout=timeout
        )

        result = response.json()

        if not isinstance(result, dict):

            return 502, {
                "status": "error",
                "message": "Invalid backend response."
            }

        return response.status_code, result

    except requests.Timeout:

        return 504, {
            "status": "error",
            "message": "Security analysis request timed out."
        }

    except requests.ConnectionError:

        return 503, {
            "status": "error",
            "message": "Unable to connect to SentinelAI backend."
        }

    except (requests.RequestException, ValueError):

        return 500, {
            "status": "error",
            "message": "An unexpected communication error occurred."
        }


# ==================================================
# SINGLE EVENT API
# ==================================================

def analyze_single_event(record):

    return send_api_request(
        "/api/analyze",
        record,
        120
    )


# ==================================================
# BATCH ANALYSIS API
# ==================================================

def analyze_batch_events(records):

    return send_api_request(
        "/api/analyze/batch",
        {"records": records},
        600
    )


# ==================================================
# CSV VALIDATION AND PREPARATION
# ==================================================

def prepare_csv_records(uploaded_file):

    if uploaded_file.size > MAX_FILE_SIZE:

        raise ValueError(
            "CSV file exceeds the 1 MiB limit."
        )

    content = uploaded_file.getvalue().decode(
        "utf-8-sig"
    )

    reader = csv.reader(
        io.StringIO(content),
        strict=True
    )

    headers = next(reader, None)

    required_columns = [
        "username",
        "failed_attempts",
        "threat_level"
    ]

    if headers is None:

        raise ValueError(
            "The uploaded CSV file is empty."
        )

    if (
        len(headers) != len(required_columns)
        or set(headers) != set(required_columns)
    ):

        raise ValueError(
            "CSV must contain exactly these columns: "
            + ", ".join(required_columns)
        )

    rows = []

    for row in reader:

        if not row:

            continue

        if len(row) != len(headers):

            raise ValueError(
                f"Invalid CSV structure near line "
                f"{reader.line_num}."
            )

        rows.append(
            dict(zip(headers, row))
        )

        if len(rows) > MAX_BATCH_SIZE:

            raise ValueError(
                f"Maximum batch size is "
                f"{MAX_BATCH_SIZE} records."
            )

    if not rows:

        raise ValueError(
            "The uploaded CSV file contains no events."
        )

    dataframe = pd.DataFrame(
        rows,
        columns=required_columns
    )

    records = []

    for row in rows:

        attempts = row["failed_attempts"]

        try:

            attempts = int(attempts)

        except (ValueError, TypeError):

            pass

        records.append({

            "username": row["username"],

            "failed_attempts": attempts,

            "threat_level": row["threat_level"]

        })

    return dataframe, records


# ==================================================
# DISPLAY SECURITY REPORT
# ==================================================

def display_security_report(
    report,
    show_raw_json=True
):

    analysis = report.get(
        "ai_analysis",
        {}
    )

    risk_level = analysis.get(
        "risk_level",
        "Unknown"
    )

    escalation_required = report.get(
        "escalation_required"
    )

    st.subheader("Security Intelligence Report")

    # DATABASE METADATA

    if report.get("id") is not None:

        st.caption(
            f"Report ID: {report['id']} | "
            f"Stored at: {report.get('created_at', 'Unknown')}"
        )

    # RISK INDICATOR

    if risk_level == "High":

        st.error(
            "HIGH RISK — Immediate investigation recommended"
        )

    elif risk_level == "Medium":

        st.warning(
            "MEDIUM RISK — Further investigation recommended"
        )

    elif risk_level == "Low":

        st.success(
            "LOW RISK — Continue routine monitoring"
        )

    else:

        st.info("Risk level unavailable")

    # SECURITY METRICS

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Username",
        report.get("username", "Unknown")
    )

    col2.metric(
        "Failed Login Attempts",
        report.get("failed_attempts", 0)
    )

    col3.metric(
        "Initial Threat Level",
        report.get("threat_level", "Unknown")
    )

    col4.metric(
        "AI Risk Level",
        risk_level
    )

    st.divider()

    # ATTACK CLASSIFICATION

    st.subheader(
        "Suspected Attack Classification"
    )

    st.info(
        analysis.get(
            "attack_type",
            "Attack classification unavailable"
        )
    )

    # ESCALATION STATUS

    st.subheader("Escalation Status")

    if escalation_required is True:

        st.error(
            "Human review required. This event "
            "has been flagged for escalation."
        )

    elif escalation_required is False:

        st.success(
            "Standard handling recommended."
        )

    else:

        st.warning(
            "Escalation decision unavailable."
        )

    st.divider()

    # AI ANALYSIS

    st.subheader("AI Threat Analysis")

    st.write(
        analysis.get(
            "explanation",
            "No explanation available."
        )
    )

    # RECOMMENDATIONS

    st.subheader(
        "Recommended Mitigation Actions"
    )

    st.write(
        analysis.get(
            "recommendation",
            "No recommendation available."
        )
    )

    st.divider()

    # KNOWLEDGE SOURCES

    st.subheader(
        "Retrieved Knowledge Sources"
    )

    sources = analysis.get(
        "retrieved_sources",
        []
    )

    if sources:

        for index, source in enumerate(
            sources,
            start=1
        ):

            st.text(f"{index}. {source}")

    else:

        st.warning(
            "No knowledge sources available."
        )

    st.caption(
        "AI-generated assessments are advisory "
        "and require human verification. "
        "Retrieved sources provide context "
        "but do not confirm an attack."
    )

    if show_raw_json:

        with st.expander(
            "View Raw JSON Report"
        ):

            st.json(report)


# ==================================================
# NAVIGATION CONFIGURATION
# ==================================================

NAVIGATION_ICONS = {

    "Overview": "🏠",

    "Single Event Analysis": "🔍",

    "Batch Analysis": "📊",

    "Risk Analytics": "📈",

    "Security Reports": "📋",

    "Historical Reports": "🗄️",

    "About": "ℹ️"

}


# ==================================================
# SIDEBAR
# ==================================================

with st.sidebar:

    st.title("🛡️ SentinelAI")

    st.caption(
        "SECURITY INTELLIGENCE PLATFORM"
    )

    st.divider()

    page = st.radio(

        "Navigation",

        list(NAVIGATION_ICONS.keys()),

        format_func=lambda name: (
            f"{NAVIGATION_ICONS[name]} {name}"
        )

    )

    st.divider()

    st.subheader("System Status")

    backend_online = check_backend_health()

    if backend_online:

        st.success("🟢 Backend Online")

    else:

        st.error("🔴 Backend Offline")

    st.caption("Backend connectivity status")

    st.divider()

    st.caption("VERSION 2.0")

    st.caption(
        "AI-Assisted Security Operations"
    )


# ==================================================
# PAGE 1 — OVERVIEW
# ==================================================

if page == "Overview":

    st.caption(
        "SECURITY OPERATIONS / OVERVIEW"
    )

    st.title("🛡️ SentinelAI 2.0")

    st.subheader(
        "Generative AI-Powered Cybersecurity "
        "Threat Intelligence System"
    )

    st.write(
        "An intelligent security analysis platform "
        "designed to assess suspicious authentication "
        "events, retrieve cybersecurity knowledge, "
        "generate actionable threat intelligence "
        "and maintain historical security reports."
    )

    st.divider()

    # PLATFORM STATUS

    st.subheader("Platform Status")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Backend Status",
        "Online" if backend_online else "Offline"
    )

    col2.metric(
        "RAG Engine",
        "Integrated"
    )

    col3.metric(
        "Agent Framework",
        "LangGraph"
    )

    col4.metric(
        "API Version",
        "2.0"
    )

    st.divider()

    # PLATFORM CAPABILITIES

    st.subheader("Platform Capabilities")

    capabilities = [

        (
            "🔍 Threat Detection",
            "Analyze suspicious authentication events "
            "and identify potential cybersecurity threats."
        ),

        (
            "🤖 AI Threat Intelligence",
            "Generate structured AI-powered threat "
            "assessments and mitigation recommendations."
        ),

        (
            "📚 Knowledge Retrieval",
            "Retrieve relevant cybersecurity knowledge "
            "using RAG and ChromaDB."
        ),

        (
            "🚨 Risk Escalation",
            "Flag security events that require "
            "human investigation and review."
        ),

        (
            "📊 Batch Analysis",
            "Process multiple authentication security "
            "events through CSV uploads."
        ),

        (
            "📈 Risk Analytics",
            "Explore interactive historical and "
            "latest-batch security analytics."
        ),

        (
            "📋 Report Export",
            "Download security intelligence reports "
            "in JSON and CSV formats."
        ),

        (
            "🛡️ Structured Validation",
            "Validate incoming security records "
            "using Pydantic data models."
        ),

        (
            "🗄️ Persistent Database",
            "Store successfully generated security "
            "reports in SQLite across sessions."
        ),

        (
            "🔎 Historical Intelligence",
            "Search, filter, retrieve and inspect "
            "previously generated security reports."
        ),

        (
            "📉 Historical Trend Analysis",
            "Explore daily security report trends "
            "across configurable time periods."
        ),

        (
            "👥 User Intelligence",
            "Identify frequently reported users, "
            "failed authentication attempts "
            "and escalation patterns."
        )

    ]

    for index in range(
        0,
        len(capabilities),
        2
    ):

        columns = st.columns(2)

        for column, capability in zip(
            columns,
            capabilities[index:index + 2]
        ):

            with column:

                with st.container(border=True):

                    st.markdown(
                        f"### {capability[0]}"
                    )

                    st.write(capability[1])

    st.divider()

    # PROCESSING WORKFLOW

    st.subheader(
        "Intelligence Processing Workflow"
    )

    workflow = [

        ("01", "Event Input"),

        ("02", "Validation"),

        ("03", "RAG Retrieval"),

        ("04", "AI Analysis"),

        ("05", "Risk Decision"),

        ("06", "Database Storage")

    ]

    for column, step in zip(
        st.columns(6),
        workflow
    ):

        with column:

            with st.container(border=True):

                st.caption(step[0])

                st.markdown(
                    f"**{step[1]}**"
                )

    st.divider()

    # SESSION ACTIVITY

    st.subheader(
        "Current Session Activity"
    )

    single_report = st.session_state.get(
        "single_event_report"
    )

    batch_result = st.session_state.get(
        "batch_analysis_result"
    )

    batch_summary = (
        batch_result.get("summary", {})
        if batch_result is not None
        else {}
    )

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Single Report Available",
        "Yes" if single_report else "No"
    )

    col2.metric(
        "Latest Batch Events",
        batch_summary.get("total_records", 0)
    )

    col3.metric(
        "Successful Batch Reports",
        batch_summary.get("successful", 0)
    )

    st.caption(
        "Activity reflects the current session "
        "and latest batch, not historical totals."
    )

    st.info(
        "Visit Historical Reports to access stored "
        "security intelligence or Risk Analytics "
        "to explore persistent security statistics."
    )


# ==================================================
# PAGE 2 — SINGLE EVENT ANALYSIS
# ==================================================

elif page == "Single Event Analysis":

    st.caption(
        "SECURITY OPERATIONS / EVENT ANALYSIS"
    )

    st.title("🔍 Single Event Analysis")

    st.write(
        "Submit an authentication security event "
        "for AI-powered threat intelligence analysis."
    )

    st.divider()

    if not backend_online:

        st.warning(
            "The SentinelAI backend is offline. "
            "Please start the Flask API server."
        )

    with st.form("single_event_form"):

        st.subheader("Security Event Details")

        username = st.text_input(

            "Username",

            placeholder="Enter username",

            max_chars=100

        )

        col1, col2 = st.columns(2)

        with col1:

            failed_attempts = st.number_input(

                "Failed Login Attempts",

                min_value=0,

                value=0,

                step=1

            )

        with col2:

            threat_level = st.selectbox(

                "Initial Threat Level",

                ["Low", "Medium", "High"]

            )

        submitted = st.form_submit_button(

            "Analyze Security Event",

            type="primary",

            disabled=not backend_online

        )

    if submitted:

        st.session_state.pop(
            "single_event_report",
            None
        )

        if not username.strip():

            st.error(
                "Username cannot be empty."
            )

        else:

            record = {

                "username": username.strip(),

                "failed_attempts": int(
                    failed_attempts
                ),

                "threat_level": threat_level

            }

            with st.spinner(
                "SentinelAI is analyzing "
                "the security event..."
            ):

                status_code, result = (
                    analyze_single_event(record)
                )

            if (
                status_code == 200
                and result.get("status") == "success"
                and isinstance(result.get("report"), dict)
            ):

                st.session_state[
                    "single_event_report"
                ] = result["report"]

                st.success(
                    "Security event analyzed and "
                    "stored successfully!"
                )

            else:

                st.error(
                    result.get(
                        "message",
                        "Security analysis failed."
                    )
                )

    if "single_event_report" in st.session_state:

        st.divider()

        display_security_report(
            st.session_state["single_event_report"]
        )

        st.info(
            "This report is available in Historical "
            "Reports and can be downloaded from "
            "Security Reports."
        )


# ==================================================
# PAGE 3 — BATCH ANALYSIS
# ==================================================

elif page == "Batch Analysis":

    st.caption(
        "SECURITY OPERATIONS / BATCH PROCESSING"
    )

    st.title("📊 Batch Threat Analysis")

    st.write(
        "Upload a CSV file containing multiple "
        "authentication security events."
    )

    st.caption(
        f"Maximum batch size: {MAX_BATCH_SIZE} events."
    )

    st.divider()

    if not backend_online:

        st.warning(
            "The SentinelAI backend is offline."
        )

    with st.expander(
        "View Required CSV Format"
    ):

        st.code(

            "username,failed_attempts,threat_level\n"
            "admin,10,High\n"
            "john,2,Low\n"
            "alice,7,Medium",

            language="csv"

        )

    uploaded_file = st.file_uploader(

        "Upload Security Events CSV",

        type=["csv"]

    )

    if uploaded_file is not None:

        try:

            dataframe, records = (
                prepare_csv_records(uploaded_file)
            )

            st.subheader(
                "Uploaded Security Events"
            )

            st.dataframe(
                dataframe,
                hide_index=True
            )

            st.metric(
                "Total Uploaded Events",
                len(dataframe)
            )

            if st.button(

                "Analyze Batch Events",

                type="primary",

                disabled=not backend_online

            ):

                st.session_state.pop(
                    "batch_analysis_result",
                    None
                )

                st.session_state.pop(
                    "batch_filename",
                    None
                )

                with st.spinner(
                    "SentinelAI is analyzing "
                    "multiple security events..."
                ):

                    status_code, result = (
                        analyze_batch_events(records)
                    )

                if (
                    status_code == 200
                    and result.get("status") in [
                        "success",
                        "partial_success",
                        "unsuccessful"
                    ]
                    and isinstance(
                        result.get("summary"),
                        dict
                    )
                ):

                    st.session_state[
                        "batch_analysis_result"
                    ] = result

                    st.session_state[
                        "batch_filename"
                    ] = uploaded_file.name

                else:

                    st.error(
                        result.get(
                            "message",
                            "Batch analysis failed."
                        )
                    )

        except UnicodeDecodeError:

            st.error(
                "Unable to decode the CSV file. "
                "Please use UTF-8 encoding."
            )

        except csv.Error:

            st.error(
                "Invalid CSV file format."
            )

        except ValueError as error:

            st.error(str(error))

    # DISPLAY BATCH RESULTS

    if "batch_analysis_result" in st.session_state:

        result = st.session_state[
            "batch_analysis_result"
        ]

        st.divider()

        st.subheader(
            "Latest Batch Analysis Summary"
        )

        st.caption(
            "Analyzed file: "
            + st.session_state.get(
                "batch_filename",
                "Unknown"
            )
        )

        summary = result.get(
            "summary",
            {}
        )

        batch_status = result.get("status")

        if batch_status == "success":

            st.success(
                "All security events analyzed "
                "and stored successfully."
            )

        elif batch_status == "partial_success":

            st.warning(
                "Batch completed with "
                "unsuccessful records."
            )

        else:

            st.error(
                "No security events were "
                "analyzed successfully."
            )

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "Total Events",
            summary.get("total_records", 0)
        )

        col2.metric(
            "Successful",
            summary.get("successful", 0)
        )

        col3.metric(
            "Rejected",
            summary.get("rejected", 0)
        )

        col4.metric(
            "Failed",
            summary.get("failed", 0)
        )

        total_records = summary.get(
            "total_records",
            0
        )

        successful_records = summary.get(
            "successful",
            0
        )

        if total_records > 0:

            success_rate = (
                successful_records / total_records
            )

            st.progress(

                success_rate,

                text=f"Success Rate: {success_rate:.1%}"

            )

        st.info(
            "Visit Risk Analytics to explore charts, "
            "Security Reports to download results, "
            "or Historical Reports to view stored reports."
        )

        st.divider()

        reports = result.get(
            "reports",
            []
        )

        if reports:

            st.subheader(
                "Security Intelligence Reports"
            )

            for index, report in enumerate(
                reports,
                start=1
            ):

                username = report.get(
                    "username",
                    "Unknown"
                )

                with st.expander(
                    f"Report {index} — {username}"
                ):

                    display_security_report(

                        report,

                        show_raw_json=False

                    )

        rejected_records = result.get(
            "rejected_records",
            []
        )

        if rejected_records:

            st.subheader(
                "Rejected Security Records"
            )

            st.dataframe(

                pd.DataFrame(rejected_records),

                hide_index=True

            )

            st.caption(
                "Record indices start at zero."
            )

        failed_records = result.get(
            "failed_records",
            []
        )

        if failed_records:

            st.subheader(
                "Failed Security Records"
            )

            st.dataframe(

                pd.DataFrame(failed_records),

                hide_index=True

            )

        with st.expander(
            "View Raw Batch Response"
        ):

            st.json(result)


# ==================================================
# PAGE 4 — RISK ANALYTICS
# ==================================================

elif page == "Risk Analytics":

    st.caption(
        "SECURITY OPERATIONS / ANALYTICS"
    )

    st.title("📈 Security Risk Analytics")

    st.write(
        "Explore historical security intelligence, "
        "AI-generated risk assessments, authentication "
        "attempts and batch processing outcomes."
    )

    st.divider()

    # ANALYTICS MODE SELECTION

    analytics_mode = st.radio(

        "Select Analytics Mode",

        options=[

            "Historical Analytics",

            "Latest Batch Analytics"

        ],

        horizontal=True,

        key="security_analytics_mode"

    )

    st.divider()

    # HISTORICAL ANALYTICS

    if analytics_mode == "Historical Analytics":

        if not backend_online:

            st.error(
                "The SentinelAI backend is offline. "
                "Start the Flask API server to "
                "retrieve historical analytics."
            )

        else:

            display_historical_analytics()

    # LATEST BATCH ANALYTICS

    elif analytics_mode == "Latest Batch Analytics":

        st.subheader(
            "Latest Batch Security Analytics"
        )

        st.caption(
            "Analyze reports generated from the "
            "latest batch in the current session."
        )

        if "batch_analysis_result" in st.session_state:

            st.caption(

                "Data source: "

                + st.session_state.get(

                    "batch_filename",

                    "Latest batch"

                )

            )

            display_security_analytics(

                st.session_state[
                    "batch_analysis_result"
                ]

            )

        else:

            st.info(
                "No batch analysis data available. "
                "Navigate to Batch Analysis and "
                "analyze a CSV file first."
            )


# ==================================================
# PAGE 5 — SECURITY REPORTS
# ==================================================

elif page == "Security Reports":

    st.caption(
        "SECURITY OPERATIONS / REPORTS"
    )

    display_reports_page()


# ==================================================
# PAGE 6 — HISTORICAL REPORTS
# ==================================================

elif page == "Historical Reports":

    if not backend_online:

        st.error(
            "The SentinelAI backend is offline. "
            "Start the Flask API server to "
            "retrieve historical reports."
        )

    else:

        display_history_page()


# ==================================================
# PAGE 7 — ABOUT
# ==================================================

elif page == "About":

    st.caption(
        "PLATFORM INFORMATION"
    )

    st.title("About SentinelAI")

    st.write(
        "SentinelAI is a Generative AI-powered "
        "cybersecurity threat intelligence platform "
        "for authentication security event analysis."
    )

    st.divider()

    st.subheader("Technology Stack")

    technology_stack = [

        (
            "AI & Intelligence",

            [
                "OpenAI",
                "LangChain",
                "LangGraph",
                "Retrieval-Augmented Generation",
                "ChromaDB"
            ]
        ),

        (
            "Backend",

            [
                "Python",
                "Flask REST API",
                "Pydantic",
                "JSON",
                "Python Logging"
            ]
        ),

        (
            "Frontend",

            [
                "Streamlit",
                "Pandas",
                "Plotly",
                "CSS",
                "TOML Configuration"
            ]
        ),

        (
            "Database",

            [
                "SQLite",
                "SQL",
                "Database Indexes",
                "Parameterized Queries",
                "Pagination",
                "SQL Aggregations",
                "Recursive CTEs"
            ]
        )

    ]

    for column, (heading, stack) in zip(

        st.columns(4),

        technology_stack

    ):

        with column:

            with st.container(border=True):

                st.markdown(
                    "### " + heading
                )

                st.markdown(
                    "\n".join(
                        "- " + item
                        for item in stack
                    )
                )

    st.divider()

    # SYSTEM ARCHITECTURE

    st.subheader("System Architecture")

    st.code(

        "Streamlit Dashboard\n"
        "        |\n"
        "        v\n"
        "Flask REST API\n"
        "        |\n"
        "        v\n"
        "LangGraph Security Agent\n"
        "        |\n"
        "        v\n"
        "Pydantic Validation\n"
        "        |\n"
        "        v\n"
        "RAG + ChromaDB Retrieval\n"
        "        |\n"
        "        v\n"
        "OpenAI Threat Analysis\n"
        "        |\n"
        "        v\n"
        "Risk Escalation Decision\n"
        "        |\n"
        "        v\n"
        "Structured Security Report\n"
        "        |\n"
        "        v\n"
        "SQLite Database Storage\n"
        "        |\n"
        "        v\n"
        "Historical Analytics Engine\n"
        "        |\n"
        "        v\n"
        "Interactive Charts & Report Export",

        language="text"

    )

    st.divider()

    # PLATFORM FEATURES

    st.subheader("Platform Features")

    st.markdown(

        "- Single-event security analysis\n"

        "- Batch security event processing\n"

        "- Retrieval-Augmented Generation\n"

        "- Structured AI threat intelligence\n"

        "- LangGraph agent orchestration\n"

        "- Human-in-the-loop escalation decisions\n"

        "- Persistent SQLite database storage\n"

        "- Historical report search and filtering\n"

        "- Historical report pagination\n"

        "- Persistent historical security analytics\n"

        "- Configurable daily security report trends\n"

        "- User intelligence and risk distribution\n"

        "- Latest batch analytics\n"

        "- JSON and CSV report exports\n"

        "- REST API integration"

    )

    st.divider()

    # CURRENT LIMITATIONS

    st.subheader("Current Limitations")

    st.markdown(

        "- Initial threat levels are supplied by the user.\n"

        "- Analysis uses limited authentication event details.\n"

        "- AI assessments do not confirm actual attacks.\n"

        "- The local API does not yet provide authentication.\n"

        "- Historical trends reflect report creation dates, "
        "not actual attack dates.\n"

        "- Repeated analyses create separate database records.\n"

        "- Historical failed-attempt totals may include "
        "repeated observations of the same event.\n"

        "- Suspected attack categories use exact "
        "AI-generated labels.\n"

        "- Concurrent database writes may cause temporary "
        "differences between analytics totals.\n"

        "- SQLite is intended for the current local MVP."

    )

    st.warning(
        "SentinelAI provides AI-assisted security "
        "analysis. All recommendations require "
        "human verification."
    )

    st.caption(
        "Current version: SentinelAI 2.0"
    )


# ==================================================
# APPLICATION FOOTER
# ==================================================

st.divider()

st.caption(
    "🛡️ SentinelAI 2.0 | "
    "AI-Powered Cybersecurity Intelligence | "
    "Human-in-the-Loop Security Analysis"
)