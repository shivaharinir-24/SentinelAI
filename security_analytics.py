import pandas as pd
import plotly.express as px
import streamlit as st


# RISK COLOR CONFIGURATION

RISK_COLORS = {
    "High": "#EF4444",
    "Medium": "#F59E0B",
    "Low": "#22C55E",
    "Unknown": "#94A3B8"
}


# CONVERT SECURITY REPORTS INTO A DATAFRAME

def prepare_analytics_data(reports):

    records = []

    for report in reports:

        analysis = report.get("ai_analysis", {})

        escalation = report.get("escalation_required")

        if escalation is True:
            escalation_status = "Human Review Required"

        elif escalation is False:
            escalation_status = "Standard Handling"

        else:
            escalation_status = "Unknown"

        records.append({
            "username": report.get("username", "Unknown"),
            "failed_attempts": report.get("failed_attempts", 0),
            "initial_threat_level": report.get(
                "threat_level", "Unknown"
            ),
            "ai_risk_level": analysis.get(
                "risk_level", "Unknown"
            ),
            "attack_type": analysis.get(
                "attack_type", "Unknown"
            ),
            "escalation_status": escalation_status
        })

    return pd.DataFrame(records)


# AI RISK DISTRIBUTION CHART

def create_risk_distribution_chart(dataframe):

    risk_counts = (
        dataframe["ai_risk_level"]
        .value_counts()
        .reset_index()
    )

    risk_counts.columns = ["Risk Level", "Count"]

    figure = px.pie(
        risk_counts,
        names="Risk Level",
        values="Count",
        title="AI Risk Distribution",
        hole=0.5,
        color="Risk Level",
        color_discrete_map=RISK_COLORS
    )

    figure.update_traces(
        textposition="inside",
        textinfo="percent+label"
    )

    return figure


# FAILED LOGIN ATTEMPTS CHART

def create_failed_attempts_chart(dataframe):

    figure = px.bar(
        dataframe,
        x="username",
        y="failed_attempts",
        color="ai_risk_level",
        color_discrete_map=RISK_COLORS,
        title="Failed Login Attempts by User",
        labels={
            "username": "Username",
            "failed_attempts": "Failed Login Attempts",
            "ai_risk_level": "AI Risk Level"
        },
        barmode="group",
        text_auto=True
    )

    return figure


# ESCALATION DISTRIBUTION CHART

def create_escalation_chart(dataframe):

    escalation_counts = (
        dataframe["escalation_status"]
        .value_counts()
        .reset_index()
    )

    escalation_counts.columns = [
        "Escalation Status",
        "Count"
    ]

    figure = px.pie(
        escalation_counts,
        names="Escalation Status",
        values="Count",
        title="Security Escalation Distribution",
        hole=0.5,
        color="Escalation Status",
        color_discrete_map={
            "Human Review Required": "#EF4444",
            "Standard Handling": "#22C55E",
            "Unknown": "#94A3B8"
        }
    )

    return figure


# BATCH PROCESSING OUTCOME CHART

def create_batch_outcome_chart(summary):

    outcome_data = pd.DataFrame({
        "Outcome": [
            "Successful",
            "Rejected",
            "Failed"
        ],
        "Count": [
            summary.get("successful", 0),
            summary.get("rejected", 0),
            summary.get("failed", 0)
        ]
    })

    figure = px.bar(
        outcome_data,
        x="Outcome",
        y="Count",
        color="Outcome",
        title="Batch Processing Outcomes",
        color_discrete_map={
            "Successful": "#22C55E",
            "Rejected": "#F59E0B",
            "Failed": "#EF4444"
        },
        text_auto=True
    )

    figure.update_layout(showlegend=False)

    return figure


# COMPLETE ANALYTICS DASHBOARD

def display_security_analytics(result):

    reports = result.get("reports", [])
    summary = result.get("summary", {})

    st.subheader("Security Risk Analytics")

    if not reports:

        st.warning(
            "No successful security reports available "
            "for risk analytics."
        )

        st.plotly_chart(
            create_batch_outcome_chart(summary)
        )

        return

    dataframe = prepare_analytics_data(reports)

    total_events = len(dataframe)

    total_failed_attempts = int(
        dataframe["failed_attempts"].sum()
    )

    escalation_count = int(
        (
            dataframe["escalation_status"]
            == "Human Review Required"
        ).sum()
    )

    high_risk_count = int(
        (
            dataframe["ai_risk_level"] == "High"
        ).sum()
    )

    # ANALYTICS METRICS

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Analyzed Events",
        total_events
    )

    col2.metric(
        "High AI Risk Events",
        high_risk_count
    )

    col3.metric(
        "Escalation Required",
        escalation_count
    )

    col4.metric(
        "Failed Login Attempts",
        total_failed_attempts
    )

    st.divider()

    # FIRST ROW OF CHARTS

    col1, col2 = st.columns(2)

    with col1:

        st.plotly_chart(
            create_risk_distribution_chart(dataframe)
        )

    with col2:

        st.plotly_chart(
            create_failed_attempts_chart(dataframe)
        )

    # SECOND ROW OF CHARTS

    col3, col4 = st.columns(2)

    with col3:

        st.plotly_chart(
            create_escalation_chart(dataframe)
        )

    with col4:

        st.plotly_chart(
            create_batch_outcome_chart(summary)
        )

    st.divider()

    st.subheader("Security Analytics Data")

    st.dataframe(
        dataframe,
        hide_index=True
    )

    st.caption(
        "Risk analytics are based on successfully analyzed "
        "events in the latest batch, not historical data."
    )