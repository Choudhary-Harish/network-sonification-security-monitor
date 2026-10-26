"""Streamlit page for offline PCAP analysis and CSV export."""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
import tempfile
from pathlib import Path

import streamlit as st

from app.analysis.anomaly_detector import detect_anomalies
from app.analysis.offline_pcap_analyzer import analyze_capture
from app.analysis.report_exporter import report_csv_bytes
from app.system.system_metrics import get_system_metrics


st.set_page_config(
    page_title="Offline PCAP Analyzer",
    page_icon="🔎",
    layout="wide",
)

st.title("🔎 Offline PCAP / PCAPNG Analyzer")
st.caption(
    "Analyze a capture file locally. Only upload captures you own "
    "or are authorized to inspect."
)

with st.sidebar:
    st.subheader("Local System")
    try:
        metrics = get_system_metrics()
        st.metric("CPU usage", f"{metrics['cpu_percent']:.1f}%")
        st.metric("RAM usage", f"{metrics['memory_percent']:.1f}%")
        st.caption(
            f"RAM: {metrics['memory_used_gb']:.2f} / "
            f"{metrics['memory_total_gb']:.2f} GB"
        )
    except RuntimeError as error:
        st.warning(str(error))

uploaded = st.file_uploader(
    "Choose a capture file",
    type=["pcap", "pcapng", "cap"],
)

if uploaded is not None:
    suffix = Path(uploaded.name).suffix.lower()
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            prefix="network_monitor_",
            suffix=suffix,
            delete=False,
        ) as temporary:
            temporary.write(uploaded.getvalue())
            temporary_path = Path(temporary.name)

        with st.spinner("Analyzing capture..."):
            report = analyze_capture(temporary_path)

        st.success("Capture analysis completed.")
        first, second, third, fourth = st.columns(4)
        first.metric("Packets", f"{report['total_packets']:,}")
        second.metric("Total bytes", f"{report['total_bytes']:,}")
        third.metric("Duration", f"{report['duration_seconds']:.4f} s")
        fourth.metric(
            "Packets/sec",
            f"{report['packets_per_second']:.2f}",
        )

        left, right = st.columns(2)
        with left:
            st.subheader("Protocol distribution")
            protocols = report["protocol_counts"]
            if protocols:
                st.bar_chart(protocols)
            else:
                st.info("No packets found.")

            st.subheader("Top source IPs")
            st.dataframe(
                [{"IP": ip, "Packets": count}
                 for ip, count in report["top_source_ips"]],
                use_container_width=True,
                hide_index=True,
            )

        with right:
            st.subheader("Most active ports")
            st.dataframe(
                [{"Port": port, "Occurrences": count}
                 for port, count in report["top_ports"]],
                use_container_width=True,
                hide_index=True,
            )

            st.subheader("Top destination IPs")
            st.dataframe(
                [{"IP": ip, "Packets": count}
                 for ip, count in report["top_destination_ips"]],
                use_container_width=True,
                hide_index=True,
            )

        st.subheader("Heuristic anomaly findings")
        findings = detect_anomalies(report)
        st.dataframe(findings, use_container_width=True, hide_index=True)
        st.caption(
            "Heuristic flags are for investigation, not confirmation of "
            "malicious activity. Capture duration and traffic context matter."
        )

        st.download_button(
            "⬇️ Download analysis report (CSV)",
            data=report_csv_bytes(report),
            file_name=f"{Path(uploaded.name).stem}_analysis.csv",
            mime="text/csv",
        )

        with st.expander("View complete analysis report"):
            st.json(report)

    except (ValueError, OSError) as error:
        st.error(f"Could not analyze this capture: {error}")
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
else:
    st.info("Upload a PCAP, PCAPNG, or CAP file to begin analysis.")
