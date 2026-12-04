import streamlit as st

from report_exporter import (
    generate_report_filename,
    export_single_report_json,
    export_batch_report_json,
    export_security_reports_csv
)


# ==================================================
# SINGLE EVENT REPORT DOWNLOAD
# ==================================================

def display_single_report_download(report):

    st.subheader("Individual Security Report")

    analysis = report.get("ai_analysis", {})

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Username",
        report.get("username", "Unknown")
    )

    col2.metric(
        "Failed Login Attempts",
        report.get("failed_attempts", 0)
    )

    col3.metric(
        "AI Risk Level",
        analysis.get("risk_level", "Unknown")
    )

    st.write(
        "Download the complete individual security "
        "assessment, including AI analysis, mitigation "
        "recommendations and retrieved knowledge sources."
    )

    st.download_button(
        label="Download Single Report (JSON)",
        data=export_single_report_json(report),
        file_name=generate_report_filename(
            "sentinelai_single_report",
            "json"
        ),
        mime="application/json",
        key="download_single_json",
        type="primary"
    )

    with st.expander("Preview Single Security Report"):

        st.json(report)


# ==================================================
# BATCH REPORT DOWNLOAD
# ==================================================

def display_batch_report_download(result):

    st.subheader("Batch Security Reports")

    summary = result.get("summary", {})

    reports = result.get("reports", [])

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

    st.caption(
        "Analyzed file: "
        + st.session_state.get(
            "batch_filename",
            "Unknown"
        )
    )

    st.divider()

    col1, col2 = st.columns(2)

    # JSON DOWNLOAD

    with col1:

        st.subheader("JSON Report")

        st.write(
            "Download complete batch results, "
            "including successful reports, rejected "
            "records and processing failures."
        )

        st.download_button(
            label="Download Batch Report (JSON)",
            data=export_batch_report_json(result),
            file_name=generate_report_filename(
                "sentinelai_batch_report",
                "json"
            ),
            mime="application/json",
            key="download_batch_json",
            type="primary"
        )

    # CSV DOWNLOAD

    with col2:

        st.subheader("CSV Report")

        st.write(
            "Download successfully analyzed security "
            "reports for Excel, Power BI and other "
            "analytics applications."
        )

        st.download_button(
            label="Download Security Reports (CSV)",
            data=export_security_reports_csv(reports),
            file_name=generate_report_filename(
                "sentinelai_security_reports",
                "csv"
            ),
            mime="text/csv",
            key="download_batch_csv",
            disabled=not reports,
            type="primary"
        )

        if not reports:

            st.warning(
                "No successful reports available "
                "for CSV export."
            )

    with st.expander("Preview Complete Batch Report"):

        st.json(result)


# ==================================================
# COMPLETE SECURITY REPORTS PAGE
# ==================================================

def display_reports_page():

    st.title("📋 Security Reports")

    st.write(
        "View and download AI-generated cybersecurity "
        "intelligence reports."
    )

    st.divider()

    single_report = st.session_state.get(
        "single_event_report"
    )

    batch_result = st.session_state.get(
        "batch_analysis_result"
    )

    if single_report is None and batch_result is None:

        st.info(
            "No security reports available. "
            "Complete a single-event or batch "
            "security analysis first."
        )

        return

    if single_report is not None:

        display_single_report_download(
            single_report
        )

        st.divider()

    if batch_result is not None:

        display_batch_report_download(
            batch_result
        )

        st.divider()

    st.warning(
        "Security reports may contain sensitive "
        "authentication information. Store and "
        "share downloaded reports securely."
    )

    st.caption(
        "Reports are available for the current "
        "Streamlit session. Permanent report storage "
        "will be introduced through database integration."
    )