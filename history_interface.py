import json

import requests
import streamlit as st
import pandas as pd

from report_exporter import export_security_reports_csv


# ==================================================
# API CONFIGURATION
# ==================================================

from app_config import API_BASE_URL


# ==================================================
# RETRIEVE DATA FROM API
# ==================================================

def fetch_history_data(endpoint, params=None):

    try:

        response = requests.get(
            f"{API_BASE_URL}{endpoint}",
            params=params,
            timeout=15
        )

        result = response.json()

        if response.status_code == 200:

            return result, None

        return None, result.get(
            "message",
            "Unable to retrieve historical data."
        )

    except requests.Timeout:

        return None, "The request timed out."

    except requests.ConnectionError:

        return None, "Unable to connect to SentinelAI backend."

    except (requests.RequestException, ValueError):

        return None, "Historical data retrieval failed."


# ==================================================
# RETRIEVE HISTORICAL REPORTS
# ==================================================

def fetch_historical_reports(
    limit=10,
    offset=0,
    risk_level=None,
    username=None
):

    parameters = {
        "limit": limit,
        "offset": offset
    }

    if risk_level and risk_level != "All":

        parameters["risk_level"] = risk_level

    if username:

        parameters["username"] = username.strip()

    return fetch_history_data(
        "/api/reports",
        parameters
    )


# ==================================================
# RETRIEVE INDIVIDUAL REPORT
# ==================================================

def fetch_individual_report(report_id):

    return fetch_history_data(
        f"/api/reports/{report_id}"
    )


# ==================================================
# RETRIEVE HISTORICAL STATISTICS
# ==================================================

def fetch_historical_statistics():

    return fetch_history_data(
        "/api/statistics"
    )


# ==================================================
# PREPARE REPORT TABLE
# ==================================================

def prepare_history_dataframe(reports):

    rows = []

    for report in reports:

        analysis = report.get(
            "ai_analysis",
            {}
        )

        escalation = report.get(
            "escalation_required"
        )

        if escalation is True:

            escalation_status = "Required"

        elif escalation is False:

            escalation_status = "Not Required"

        else:

            escalation_status = "Unknown"

        rows.append({

            "Report ID": report.get("id"),

            "Username": report.get("username"),

            "Failed Attempts": report.get(
                "failed_attempts"
            ),

            "Initial Threat": report.get(
                "threat_level"
            ),

            "AI Risk": analysis.get(
                "risk_level"
            ),

            "Attack Type": analysis.get(
                "attack_type"
            ),

            "Escalation": escalation_status,

            "Created At (UTC)": report.get(
                "created_at"
            )

        })

    return pd.DataFrame(rows)


# ==================================================
# DISPLAY INDIVIDUAL REPORT
# ==================================================

def display_historical_report(report):

    analysis = report.get(
        "ai_analysis",
        {}
    )

    risk_level = analysis.get(
        "risk_level",
        "Unknown"
    )

    st.subheader(
        f"Security Report #{report.get('id')}"
    )

    st.caption(
        f"Created at: {report.get('created_at')} UTC"
    )

    # RISK INDICATOR

    if risk_level == "High":

        st.error("HIGH RISK — Investigation recommended")

    elif risk_level == "Medium":

        st.warning("MEDIUM RISK — Further review recommended")

    elif risk_level == "Low":

        st.success("LOW RISK — Routine monitoring")

    else:

        st.info("Risk level unavailable")

    # REPORT METRICS

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Username",
        report.get("username", "Unknown")
    )

    col2.metric(
        "Failed Attempts",
        report.get("failed_attempts", 0)
    )

    col3.metric(
        "Initial Threat",
        report.get("threat_level", "Unknown")
    )

    col4.metric(
        "AI Risk",
        risk_level
    )

    st.divider()

    # ATTACK CLASSIFICATION

    st.subheader("Suspected Attack Classification")

    st.info(
        analysis.get(
            "attack_type",
            "Unavailable"
        )
    )

    # ESCALATION STATUS

    st.subheader("Escalation Status")

    escalation = report.get(
        "escalation_required"
    )

    if escalation is True:

        st.error("Human review required.")

    elif escalation is False:

        st.success("Standard handling recommended.")

    else:

        st.warning("Escalation decision unavailable.")

    # AI EXPLANATION

    st.subheader("AI Threat Analysis")

    st.write(
        analysis.get(
            "explanation",
            "Unavailable"
        )
    )

    # RECOMMENDATIONS

    st.subheader("Recommended Mitigation")

    st.write(
        analysis.get(
            "recommendation",
            "Unavailable"
        )
    )

    # RETRIEVED SOURCES

    st.subheader("Retrieved Knowledge Sources")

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

        st.info("No knowledge sources available.")

    st.caption(
        "AI-generated assessments require human "
        "verification and do not confirm an attack."
    )

    # RAW JSON

    with st.expander("View Raw JSON Report"):

        st.json(report)

    # DOWNLOAD INDIVIDUAL REPORT

    st.download_button(

        label="Download Individual Report",

        data=json.dumps(
            report,
            indent=4,
            ensure_ascii=False
        ).encode("utf-8"),

        file_name=(
            f"sentinelai_report_{report.get('id')}.json"
        ),

        mime="application/json",

        key=f"historical_report_{report.get('id')}"

    )


# ==================================================
# HISTORICAL REPORTS PAGE
# ==================================================

def display_history_page():

    st.caption(
        "SECURITY OPERATIONS / REPORT HISTORY"
    )

    st.title("Historical Security Reports")

    st.write(
        "Search, filter and inspect permanently "
        "stored security intelligence reports."
    )

    st.divider()

    # ----------------------------------------------
    # HISTORICAL SUMMARY
    # ----------------------------------------------

    statistics_result, error = (
        fetch_historical_statistics()
    )

    if error:

        st.error(error)

        return

    statistics = statistics_result.get(
        "statistics",
        {}
    )

    st.subheader("Historical Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Reports",
        statistics.get("total_reports", 0)
    )

    col2.metric(
        "High Risk Reports",
        statistics.get("high_risk_reports", 0)
    )

    col3.metric(
        "Escalations",
        statistics.get("escalation_required", 0)
    )

    col4.metric(
        "Unique Users",
        statistics.get("unique_users", 0)
    )

    st.divider()

    # ----------------------------------------------
    # PAGINATION STATE
    # ----------------------------------------------

    if "history_page_number" not in st.session_state:

        st.session_state.history_page_number = 1

    def reset_history_page():

        st.session_state.history_page_number = 1

    # ----------------------------------------------
    # FILTERS
    # ----------------------------------------------

    st.subheader("Search and Filter Reports")

    col1, col2, col3 = st.columns(3)

    with col1:

        username = st.text_input(

            "Search Username",

            placeholder="Enter exact username",

            max_chars=100,

            key="history_username",

            on_change=reset_history_page

        )

    with col2:

        risk_level = st.selectbox(

            "AI Risk Level",

            ["All", "High", "Medium", "Low"],

            key="history_risk_level",

            on_change=reset_history_page

        )

    with col3:

        page_size = st.selectbox(

            "Reports Per Page",

            [5, 10, 20, 50, 100],

            index=1,

            key="history_page_size",

            on_change=reset_history_page

        )

    st.button(
        "Refresh Reports",
        on_click=reset_history_page
    )

    page_number = (
        st.session_state.history_page_number
    )

    offset = (
        (page_number - 1) * page_size
    )

    # ----------------------------------------------
    # RETRIEVE REPORTS
    # ----------------------------------------------

    with st.spinner("Retrieving historical reports..."):

        result, error = fetch_historical_reports(

            limit=page_size + 1,

            offset=offset,

            risk_level=risk_level,

            username=username.strip()

        )

    if error:

        st.error(error)

        return

    fetched_reports = result.get(
        "reports",
        []
    )

    has_next_page = (
        len(fetched_reports) > page_size
    )

    reports = fetched_reports[:page_size]

    st.divider()

    # ----------------------------------------------
    # REPORT TABLE
    # ----------------------------------------------

    st.subheader("Stored Security Reports")

    if not reports:

        st.info(
            "No reports match the selected filters."
        )

    else:

        dataframe = prepare_history_dataframe(
            reports
        )

        st.dataframe(

            dataframe,

            hide_index=True,

            use_container_width=True

        )

        st.caption(
            f"Page {page_number} | "
            f"Showing {len(reports)} reports"
        )

    # ----------------------------------------------
    # PAGINATION CONTROLS
    # ----------------------------------------------

    col1, col2, col3 = st.columns(3)

    with col1:

        if st.button(
            "Previous Page",
            disabled=page_number <= 1
        ):

            st.session_state.history_page_number -= 1

            st.rerun()

    with col2:

        st.write(f"Page {page_number}")

    with col3:

        if st.button(
            "Next Page",
            disabled=not has_next_page
        ):

            st.session_state.history_page_number += 1

            st.rerun()

    if not reports:

        return

    st.divider()

    # ----------------------------------------------
    # EXPORT HISTORICAL REPORTS
    # ----------------------------------------------

    st.subheader("Export Displayed Reports")

    col1, col2 = st.columns(2)

    with col1:

        st.download_button(

            label="Download JSON",

            data=json.dumps(
                reports,
                indent=4,
                ensure_ascii=False
            ).encode("utf-8"),

            file_name=(
                "sentinelai_historical_reports.json"
            ),

            mime="application/json"

        )

    with col2:

        csv_data = export_security_reports_csv(
            reports
        )

        st.download_button(

            label="Download CSV",

            data=csv_data,

            file_name=(
                "sentinelai_historical_reports.csv"
            ),

            mime="text/csv"

        )

    st.caption(
        "Downloads contain the reports displayed "
        "on the current page."
    )

    st.divider()

    # ----------------------------------------------
    # INDIVIDUAL REPORT INSPECTION
    # ----------------------------------------------

    st.subheader("Inspect Individual Report")

    report_options = {

        report["id"]: (
            f"Report #{report['id']} — "
            f"{report['username']} — "
            f"{report['ai_analysis']['risk_level']}"
        )

        for report in reports

    }

    selected_report_id = st.selectbox(

        "Select Security Report",

        options=list(report_options.keys()),

        format_func=lambda report_id: (
            report_options[report_id]
        )

    )

    if st.button(
        "View Full Security Report",
        type="primary"
    ):

        st.session_state.selected_history_report_id = (
            selected_report_id
        )

    active_report_id = st.session_state.get(
        "selected_history_report_id"
    )

    if active_report_id == selected_report_id:

        result, error = fetch_individual_report(
            selected_report_id
        )

        if error:

            st.error(error)

        else:

            st.divider()

            display_historical_report(
                result["report"]
            )

    st.warning(
        "Historical reports may contain sensitive "
        "security information. Handle exports securely."
    )