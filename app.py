import streamlit as st
import pandas as pd
import tempfile
import json

from pathlib import Path
from ids_engine import analyze_pcap, analyze_flow_csv
from database import save_report, get_history

st.set_page_config(
    page_title="Network IDS",
    page_icon="🛡️",
    layout="wide"
)

st.title("Network Intrusion Detection System")

mode = st.sidebar.radio(
    "Detection Mode",
    [
        "PCAP Analysis",
        "Machine Learning",
        "Analysis History"
    ]
)

# ---------------------------------
# PCAP ANALYSIS
# ---------------------------------

if mode == "PCAP Analysis":

    st.header("Network Traffic Monitoring")

    uploaded = st.file_uploader(
        "Upload network capture",
        type=["pcap", "pcapng"]
    )

    if uploaded and st.button("Analyze Network"):

        try:

            with st.spinner("Analyzing packets..."):

                with tempfile.TemporaryDirectory() as folder:

                    path = Path(folder) / "capture.pcap"

                    path.write_bytes(uploaded.getvalue())

                    report = analyze_pcap(str(path))

                st.session_state["report"] = report

                st.session_state["capture_name"] = uploaded.name

                save_report(uploaded.name, report)

        except Exception as error:

            st.error(str(error))

    if "report" in st.session_state:

        report = st.session_state["report"]

        st.caption(
            "Analyzed capture: " +
            st.session_state["capture_name"]
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "Packets",
            report["total_packets"]
        )

        c2.metric(
            "Traffic (MB)",
            round(report["total_bytes"] / 1000000, 2)
        )

        c3.metric(
            "Alerts",
            report["total_alerts"]
        )

        c4.metric(
            "Protocols",
            len(report["protocols"])
        )

        left, right = st.columns(2)

        with left:

            st.subheader("Protocol Distribution")

            if report["protocols"]:

                protocols = pd.Series(
                    report["protocols"]
                )

                st.bar_chart(protocols)

        with right:

            st.subheader("Top Source IP Addresses")

            if report["top_source_ips"]:

                ips = pd.Series(
                    report["top_source_ips"]
                )

                st.bar_chart(ips)

        st.subheader("Security Alerts")

        if report["alerts"]:

            st.warning(
                f'{report["total_alerts"]} rule-based alerts detected'
            )

            st.dataframe(
                pd.DataFrame(report["alerts"])
            )

        else:

            st.info(
                "No current detection rules were triggered."
            )

        st.download_button(
            "Download Security Report",
            data=json.dumps(report, indent=4),
            file_name="security_report.json",
            mime="application/json"
        )

# ---------------------------------
# MACHINE LEARNING ANALYSIS
# ---------------------------------

elif mode == "Machine Learning":

    st.header("Machine Learning Analysis")

    st.warning(
        "Experimental model - predictions require investigation."
    )

    uploaded = st.file_uploader(
        "Upload compatible network flow CSV",
        type=["csv"]
    )

    if uploaded and st.button("Run ML Analysis"):

        try:

            with st.spinner("Classifying network flows..."):

                results = analyze_flow_csv(uploaded)

                st.session_state["ml_results"] = results

                st.session_state["csv_name"] = uploaded.name

        except Exception as error:

            st.error(str(error))

    if "ml_results" in st.session_state:

        results = st.session_state["ml_results"]

        st.caption(
            "Analyzed CSV: " +
            st.session_state["csv_name"]
        )

        attacks = int(
            (results["prediction"] == 1).sum()
        )

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Total Flows",
            len(results)
        )

        c2.metric(
            "Predicted Benign",
            len(results) - attacks
        )

        c3.metric(
            "Predicted Attacks",
            attacks
        )

        st.subheader("ML Prediction Distribution")

        st.bar_chart(
            results["classification"].value_counts()
        )

        st.subheader("Prediction Results - First 200")

        st.dataframe(results.head(200))

        st.download_button(
            "Download Predictions",
            data=results.to_csv(index=False),
            file_name="ml_predictions.csv",
            mime="text/csv"
        )

# ---------------------------------
# ANALYSIS HISTORY
# ---------------------------------

else:

    st.header("Analysis History")

    history = get_history()

    if history.empty:

        st.info("No previous analyses found.")

    else:

        st.metric(
            "Completed Analyses",
            len(history)
        )

        st.dataframe(history)