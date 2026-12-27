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

st.sidebar.title("Network IDS")
st.sidebar.caption("Version 1.0 - Portfolio Prototype")

mode = st.sidebar.radio(
    "Navigation",
    [
        "PCAP Analysis",
        "Machine Learning",
        "Analysis History",
        "About Project"
    ]
)

st.title("Network Intrusion Detection System")

# PCAP ANALYSIS

if mode == "PCAP Analysis":

    st.header("Network Traffic Analysis")

    uploaded = st.file_uploader(
        "Upload a network capture",
        type=["pcap", "pcapng"]
    )

    a, b = st.columns(2)

    run_upload = a.button(
        "Analyze Uploaded Capture",
        disabled=uploaded is None
    )

    run_demo = b.button("Analyze Demo Capture")

    if run_upload or run_demo:

        try:

            with st.spinner("Analyzing network traffic..."):

                if run_demo:

                    filename = "test.pcap"

                    report = analyze_pcap(
                        "captures/test.pcap"
                    )

                else:

                    filename = uploaded.name

                    with tempfile.TemporaryDirectory() as folder:

                        path = Path(folder) / "capture.pcap"

                        path.write_bytes(uploaded.getvalue())

                        report = analyze_pcap(str(path))

                save_report(filename, report)

                st.session_state["report"] = report
                st.session_state["capture_name"] = filename

        except FileNotFoundError:

            st.error(
                "Required file missing. Run generate_test.py for the demo."
            )

        except Exception as error:

            st.error(str(error))

    if "report" in st.session_state:

        report = st.session_state["report"]

        st.caption(
            "Analyzed capture: " +
            st.session_state["capture_name"]
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Packets", report["total_packets"])

        c2.metric(
            "Traffic (MB)",
            round(report["total_bytes"] / 1000000, 2)
        )

        c3.metric("Alerts", report["total_alerts"])

        c4.metric("Protocols", len(report["protocols"]))

        left, right = st.columns(2)

        with left:

            st.subheader("Protocol Distribution")

            if report["protocols"]:
                st.bar_chart(pd.Series(report["protocols"]))

        with right:

            st.subheader("Top Source IP Addresses")

            if report["top_source_ips"]:
                st.bar_chart(pd.Series(report["top_source_ips"]))

        st.subheader("Security Alerts")

        if report["alerts"]:

            alerts = pd.DataFrame(report["alerts"])

            severity = st.selectbox(
                "Filter by severity",
                ["All", "High", "Medium"]
            )

            if severity != "All":
                alerts = alerts[
                    alerts["severity"] == severity
                ]

            st.dataframe(alerts)

        else:

            st.info("No detection rules were triggered.")

        st.download_button(
            "Download Security Report",
            data=json.dumps(report, indent=4),
            file_name="security_report.json",
            mime="application/json"
        )


# MACHINE LEARNING

elif mode == "Machine Learning":

    st.header("Experimental ML Detection")

    st.warning(
        "Experimental classifier with poor attack recall. "
        "Predictions are not confirmed security incidents."
    )

    uploaded = st.file_uploader(
        "Upload compatible flow CSV",
        type=["csv"]
    )

    if uploaded and st.button("Run ML Analysis"):

        try:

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

        attacks = int((results["prediction"] == 1).sum())

        c1, c2, c3 = st.columns(3)

        c1.metric("Total Flows", len(results))
        c2.metric("Predicted Benign", len(results) - attacks)
        c3.metric("Predicted Attacks", attacks)

        st.bar_chart(
            results["classification"].value_counts()
        )

        st.dataframe(results.head(200))

        st.download_button(
            "Download Predictions",
            data=results.to_csv(index=False),
            file_name="ml_predictions.csv",
            mime="text/csv"
        )


# ANALYSIS HISTORY

elif mode == "Analysis History":

    st.header("Analysis History")

    history = get_history()

    if history.empty:

        st.info("No previous analyses found.")

    else:

        st.metric("Completed Analyses", len(history))

        st.dataframe(history)


# ABOUT PROJECT

else:

    st.header("About the Project")

    st.write(
        "An offline network intrusion detection prototype "
        "developed by Samiksha MS."
    )

    st.subheader("Technologies")

    st.write(
        "Python, Scapy, Pandas, Scikit-learn, "
        "Streamlit, SQLite and Wireshark."
    )

    st.subheader("Detection Capabilities")

    st.write("""
    - Possible port scan detection
    - SYN burst detection
    - ICMP burst detection
    - Network traffic statistics
    - Experimental ML flow classification
    """)

    st.subheader("Limitations")

    st.write("""
    - Offline network capture analysis
    - Experimental detection thresholds
    - Limited machine learning generalization
    - No automatic attack prevention
    """)

    st.markdown(
        "[GitHub Repository]"
        "(https://github.com/SAMIKSHAMS/Network-IDS)"
    )