import streamlit as st
import requests
import pandas as pd
import plotly.express as px


# ==================================================
# CONFIGURATION
# ==================================================

from app_config import API_BASE_URL

RISK_COLORS = {
    "High": "#EF4444",
    "Medium": "#F59E0B",
    "Low": "#22C55E"
}

ESCALATION_COLORS = {
    "Human Review Required": "#EF4444",
    "Standard Handling": "#22C55E",
    "Unknown": "#94A3B8"
}


# ==================================================
# FETCH HISTORICAL ANALYTICS
# ==================================================

def fetch_historical_analytics(days=30, limit=10):

    try:

        response = requests.get(

            f"{API_BASE_URL}/api/analytics",

            params={
                "days": days,
                "limit": limit
            },

            timeout=15

        )

        result = response.json()

        if not isinstance(result, dict):

            return None, "Invalid backend response."

        if (
            response.status_code == 200
            and result.get("status") == "success"
        ):

            return result, None

        return None, result.get(
            "message",
            "Unable to retrieve historical analytics."
        )

    except requests.Timeout:

        return None, "Analytics request timed out."

    except requests.ConnectionError:

        return None, "Unable to connect to SentinelAI backend."

    except (requests.RequestException, ValueError):

        return None, "Historical analytics retrieval failed."


# ==================================================
# COMMON CHART STYLING
# ==================================================

def style_chart(figure, height=350):

    figure.update_layout(

        template="plotly_dark",

        paper_bgcolor="rgba(0,0,0,0)",

        plot_bgcolor="rgba(0,0,0,0)",

        font={
            "color": "#E2E8F0",
            "size": 12
        },

        height=height,

        margin={
            "l": 20,
            "r": 20,
            "t": 30,
            "b": 20
        },

        legend={
            "orientation": "h",
            "y": -0.2
        }

    )

    return figure


# ==================================================
# SUMMARY METRICS
# ==================================================

def display_summary_metrics(statistics):

    st.subheader("Historical Security Overview")

    col1, col2, col3 = st.columns(3)

    col1.metric(

        "Total Security Reports",

        statistics.get("total_reports", 0)

    )

    col2.metric(

        "Total Reported Failed Attempts",

        statistics.get("total_failed_attempts", 0)

    )

    col3.metric(

        "Unique Users",

        statistics.get("unique_users", 0)

    )

    col4, col5, col6 = st.columns(3)

    col4.metric(

        "High Risk Reports",

        statistics.get("high_risk_reports", 0)

    )

    col5.metric(

        "Medium Risk Reports",

        statistics.get("medium_risk_reports", 0)

    )

    col6.metric(

        "Human Review Required",

        statistics.get("escalation_required", 0)

    )

    total_reports = statistics.get(
        "total_reports",
        0
    )

    high_risk_reports = statistics.get(
        "high_risk_reports",
        0
    )

    escalation_count = statistics.get(
        "escalation_required",
        0
    )

    if total_reports > 0:

        high_risk_rate = (
            high_risk_reports / total_reports
        )

        escalation_rate = (
            escalation_count / total_reports
        )

        st.progress(

            high_risk_rate,

            text=(
                f"High Risk Report Rate: "
                f"{high_risk_rate:.1%}"
            )

        )

        st.progress(

            escalation_rate,

            text=(
                f"Human Review Rate: "
                f"{escalation_rate:.1%}"
            )

        )

    st.caption(
        "Summary metrics represent all stored reports."
    )


# ==================================================
# AI RISK DISTRIBUTION CHART
# ==================================================

def display_risk_distribution(records):

    st.subheader("AI Risk Distribution")

    dataframe = pd.DataFrame(records)

    if (
        dataframe.empty
        or dataframe["report_count"].sum() == 0
    ):

        st.info("No risk distribution data available.")

        return

    figure = px.pie(

        dataframe,

        names="risk_level",

        values="report_count",

        color="risk_level",

        color_discrete_map=RISK_COLORS,

        hole=0.55

    )

    figure.update_traces(

        textposition="inside",

        textinfo="percent+label"

    )

    style_chart(figure)

    st.plotly_chart(

        figure,

        use_container_width=True,

        key="historical_risk_distribution"

    )


# ==================================================
# ESCALATION DISTRIBUTION CHART
# ==================================================

def display_escalation_distribution(records):

    st.subheader("Escalation Distribution")

    dataframe = pd.DataFrame(records)

    if (
        dataframe.empty
        or dataframe["report_count"].sum() == 0
    ):

        st.info("No escalation data available.")

        return

    figure = px.pie(

        dataframe,

        names="escalation_status",

        values="report_count",

        color="escalation_status",

        color_discrete_map=ESCALATION_COLORS,

        hole=0.55

    )

    figure.update_traces(

        textposition="inside",

        textinfo="percent"

    )

    style_chart(figure)

    st.plotly_chart(

        figure,

        use_container_width=True,

        key="historical_escalation_distribution"

    )


# ==================================================
# DAILY SECURITY REPORT TRENDS
# ==================================================

def display_daily_security_trends(records):

    st.subheader("Daily Security Report Trends")

    dataframe = pd.DataFrame(records)

    if dataframe.empty:

        st.info("No daily trend data available.")

        return

    dataframe["report_date"] = pd.to_datetime(

        dataframe["report_date"]

    )

    dataframe = dataframe.sort_values(
        "report_date"
    )

    trend_options = {

        "Total Reports": "total_reports",

        "Failed Login Attempts": "total_failed_attempts",

        "High Risk Reports": "high_risk_reports",

        "Escalations": "escalation_count"

    }

    selected_metric = st.selectbox(

        "Select Trend Metric",

        options=list(trend_options.keys()),

        key="historical_trend_metric"

    )

    metric_column = trend_options[
        selected_metric
    ]

    figure = px.line(

        dataframe,

        x="report_date",

        y=metric_column,

        markers=True,

        labels={

            "report_date": "Date (UTC)",

            metric_column: selected_metric

        }

    )

    figure.update_traces(

        line={
            "color": "#38BDF8",
            "width": 3
        },

        marker={
            "size": 6
        },

        fill="tozeroy",

        fillcolor="rgba(56,189,248,0.10)"

    )

    figure.update_yaxes(
        rangemode="tozero"
    )

    style_chart(
        figure,
        height=400
    )

    st.plotly_chart(

        figure,

        use_container_width=True,

        key="historical_daily_trends"

    )

    st.caption(
        "Dates represent report creation dates in UTC, "
        "not confirmed attack occurrence dates."
    )


# ==================================================
# TOP USERS CHART
# ==================================================

def display_top_risk_users(records):

    st.subheader("Users by Reported Failed Attempts")

    dataframe = pd.DataFrame(records)

    if dataframe.empty:

        st.info("No user statistics available.")

        return

    dataframe = dataframe.sort_values(

        "total_failed_attempts",

        ascending=True

    )

    figure = px.bar(

        dataframe,

        x="total_failed_attempts",

        y="username",

        orientation="h",

        color="high_risk_reports",

        color_continuous_scale=[
            "#38BDF8",
            "#F59E0B",
            "#EF4444"
        ],

        text="total_failed_attempts",

        hover_data=[

            "total_reports",

            "high_risk_reports",

            "escalation_count"

        ],

        labels={

            "username": "Username",

            "total_failed_attempts": "Failed Attempts",

            "high_risk_reports": "High Risk Reports",

            "total_reports": "Total Reports",

            "escalation_count": "Escalations"

        }

    )

    figure.update_traces(
        textposition="auto"
    )

    style_chart(

        figure,

        height=max(
            350,
            len(dataframe) * 35 + 100
        )

    )

    st.plotly_chart(

        figure,

        use_container_width=True,

        key="historical_top_users"

    )


# ==================================================
# SUSPECTED ATTACK DISTRIBUTION
# ==================================================

def display_attack_distribution(records):

    st.subheader("Suspected Attack Distribution")

    dataframe = pd.DataFrame(records)

    if dataframe.empty:

        st.info("No suspected attack data available.")

        return

    dataframe = dataframe.sort_values(

        "report_count",

        ascending=True

    )

    figure = px.bar(

        dataframe,

        x="report_count",

        y="attack_type",

        orientation="h",

        text="report_count",

        color_discrete_sequence=[
            "#818CF8"
        ],

        labels={

            "attack_type": "Suspected Attack",

            "report_count": "Number of Reports"

        }

    )

    figure.update_traces(
        textposition="auto"
    )

    figure.update_yaxes(
        automargin=True
    )

    style_chart(

        figure,

        height=max(
            350,
            len(dataframe) * 40 + 100
        )

    )

    st.plotly_chart(

        figure,

        use_container_width=True,

        key="historical_attack_distribution"

    )

    st.caption(
        "Attack categories are based on AI-generated "
        "labels and do not represent confirmed attacks."
    )


# ==================================================
# USER INTELLIGENCE TABLE
# ==================================================

def display_user_intelligence_table(records):

    st.subheader("User Intelligence Summary")

    dataframe = pd.DataFrame(records)

    if dataframe.empty:

        st.info("No user intelligence data available.")

        return

    dataframe = dataframe.rename(

        columns={

            "username": "Username",

            "total_reports": "Total Reports",

            "total_failed_attempts": "Failed Attempts",

            "high_risk_reports": "High Risk Reports",

            "escalation_count": "Escalations"

        }

    )

    st.dataframe(

        dataframe,

        hide_index=True,

        use_container_width=True

    )


# ==================================================
# MAIN HISTORICAL ANALYTICS INTERFACE
# ==================================================

def display_historical_analytics():

    st.caption(
        "SECURITY OPERATIONS / HISTORICAL ANALYTICS"
    )

    st.title("Historical Security Analytics")

    st.write(
        "Explore persistent security intelligence "
        "generated from stored SQLite reports."
    )

    st.divider()

    # ----------------------------------------------
    # ANALYTICS CONFIGURATION
    # ----------------------------------------------

    st.subheader("Analytics Configuration")

    col1, col2 = st.columns(2)

    with col1:

        days = st.selectbox(

            "Daily Trend Period",

            options=[7, 14, 30, 60, 90, 180, 365],

            index=2,

            format_func=lambda value: (
                f"Last {value} days"
            ),

            key="historical_analytics_days"

        )

    with col2:

        limit = st.selectbox(

            "Maximum Users and Attack Categories",

            options=[5, 10, 20, 50],

            index=1,

            key="historical_analytics_limit"

        )

    st.button(
        "Refresh Historical Analytics",
        key="refresh_historical_analytics"
    )

    st.caption(
        "The selected period applies only to daily "
        "trends. Other charts cover all stored reports."
    )

    # ----------------------------------------------
    # FETCH ANALYTICS
    # ----------------------------------------------

    with st.spinner(
        "Retrieving historical security analytics..."
    ):

        result, error = fetch_historical_analytics(

            days=days,

            limit=limit

        )

    if error:

        st.error(error)

        return

    statistics = result.get(
        "statistics",
        {}
    )

    analytics = result.get(
        "analytics",
        {}
    )

    st.divider()

    # ----------------------------------------------
    # SUMMARY METRICS
    # ----------------------------------------------

    display_summary_metrics(
        statistics
    )

    if statistics.get("total_reports", 0) == 0:

        st.info(
            "No historical security reports available. "
            "Analyze a security event to populate "
            "the database."
        )

        return

    st.divider()

    # ----------------------------------------------
    # DISTRIBUTION CHARTS
    # ----------------------------------------------

    col1, col2 = st.columns(2)

    with col1:

        display_risk_distribution(

            analytics.get(
                "risk_distribution",
                []
            )

        )

    with col2:

        display_escalation_distribution(

            analytics.get(
                "escalation_distribution",
                []
            )

        )

    st.divider()

    # ----------------------------------------------
    # DAILY TRENDS
    # ----------------------------------------------

    display_daily_security_trends(

        analytics.get(
            "daily_security_trends",
            []
        )

    )

    st.divider()

    # ----------------------------------------------
    # USER AND ATTACK CHARTS
    # ----------------------------------------------

    col1, col2 = st.columns(2)

    with col1:

        display_top_risk_users(

            analytics.get(
                "top_risk_users",
                []
            )

        )

    with col2:

        display_attack_distribution(

            analytics.get(
                "attack_distribution",
                []
            )

        )

    st.divider()

    # ----------------------------------------------
    # USER INTELLIGENCE TABLE
    # ----------------------------------------------

    display_user_intelligence_table(

        analytics.get(
            "top_risk_users",
            []
        )

    )

    # ----------------------------------------------
    # RAW ANALYTICS RESPONSE
    # ----------------------------------------------

    with st.expander(
        "View Raw Historical Analytics"
    ):

        st.json(result)

    st.warning(
        "AI-generated risk assessments require human "
        "verification. Repeated analyses contribute "
        "separate records to historical statistics."
    )