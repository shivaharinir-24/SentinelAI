import streamlit as st


def apply_dashboard_styles():

    st.markdown(
        """
        <style>

        /* MAIN DASHBOARD */

        .stApp {
            background-color: #080F1E;
        }

        .block-container {
            padding-top: 2.5rem;
            padding-bottom: 2rem;
            max-width: 1500px;
        }


        /* SIDEBAR */

        [data-testid="stSidebar"] {
            background-color: #111C30;
            border-right: 1px solid #263750;
        }

        [data-testid="stSidebar"] h1 {
            color: #38BDF8;
            font-weight: 800;
            letter-spacing: 0.5px;
        }


        /* HEADINGS */

        h1 {
            color: #F1F5F9;
            font-weight: 800;
            letter-spacing: -0.5px;
        }

        h2 {
            color: #E2E8F0;
            font-weight: 700;
        }

        h3 {
            color: #CBD5E1;
            font-weight: 600;
        }


        /* METRIC CARDS */

        [data-testid="stMetric"] {
            background-color: #111C30;
            border: 1px solid #263750;
            border-radius: 14px;
            padding: 20px;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
            transition: border-color 0.2s ease;
        }

        [data-testid="stMetric"]:hover {
            border-color: #38BDF8;
        }

        [data-testid="stMetricLabel"] {
            color: #94A3B8;
            font-weight: 500;
        }

        [data-testid="stMetricValue"] {
            color: #F1F5F9;
            font-weight: 700;
            font-size: 1.8rem;
        }


        /* BUTTONS */

        .stButton button,
        .stDownloadButton button,
        .stFormSubmitButton button {
            border-radius: 9px;
            font-weight: 600;
            padding: 0.6rem 1.2rem;
            transition: border-color 0.2s ease;
        }

        .stButton button:hover,
        .stDownloadButton button:hover,
        .stFormSubmitButton button:hover {
            border-color: #38BDF8;
        }


        /* INPUT FIELDS */

        .stTextInput input,
        .stNumberInput input {
            border-radius: 8px;
        }


        /* FORMS */

        [data-testid="stForm"] {
            background-color: #111C30;
            border: 1px solid #263750;
            border-radius: 14px;
            padding: 24px;
        }


        /* FILE UPLOADER */

        [data-testid="stFileUploaderDropzone"] {
            background-color: #111C30;
            border: 1px dashed #38BDF8;
            border-radius: 12px;
            padding: 20px;
        }


        /* EXPANDABLE REPORTS */

        [data-testid="stExpander"] {
            background-color: #111C30;
            border-radius: 10px;
        }


        /* DATA TABLES */

        [data-testid="stDataFrame"] {
            border: 1px solid #263750;
            border-radius: 10px;
            overflow: hidden;
        }


        /* ALERTS */

        [data-testid="stAlert"] {
            border-radius: 10px;
        }


        /* PLOTLY CHARTS */

        [data-testid="stPlotlyChart"] {
            background-color: #111C30;
            border: 1px solid #263750;
            border-radius: 14px;
            padding: 10px;
        }


        /* DIVIDERS */

        hr {
            border-color: #263750;
        }


        /* CAPTIONS */

        [data-testid="stCaptionContainer"] {
            color: #94A3B8;
        }


        /* SCROLLBAR */

        ::-webkit-scrollbar {
            width: 8px;
            height: 8px;
        }

        ::-webkit-scrollbar-track {
            background: #080F1E;
        }

        ::-webkit-scrollbar-thumb {
            background: #334155;
            border-radius: 10px;
        }

        ::-webkit-scrollbar-thumb:hover {
            background: #475569;
        }


        /* RESPONSIVE DESIGN */

        @media (max-width: 768px) {

            .block-container {
                padding: 1rem;
            }

            [data-testid="stMetric"] {
                padding: 12px;
            }

            [data-testid="stMetricValue"] {
                font-size: 1.4rem;
            }

        }

        </style>
        """,
        unsafe_allow_html=True
    )