from datetime import datetime

import plotly.graph_objects as go
import streamlit as st

from app.dashboard.dashboard_controller import DashboardController
from app.dashboard.dashboard_state import DashboardState


st.set_page_config(
    page_title="Network Sonification & Security Monitor",
    page_icon="🛡️",
    layout="wide",
)


WIDGET_DEFAULTS = {
    "metrics": True,
    "timeline": True,
    "protocols": True,
    "services": True,
    "devices": True,
    "security": True,
}

WIDGET_LABELS = {
    "metrics": "KPI Metrics",
    "timeline": "Live Traffic Timeline",
    "protocols": "Protocol Distribution",
    "services": "Top Services",
    "devices": "Observed Devices",
    "security": "Security Events",
}

MAX_TIMELINE_SAMPLES = 60


def initialize_dashboard_preferences() -> None:
    """Initialize widget preferences and timeline history."""

    st.session_state.setdefault("dashboard_layout", "Default")

    for name, visible in WIDGET_DEFAULTS.items():
        st.session_state.setdefault(f"widget_{name}", visible)

    st.session_state.setdefault("traffic_timeline", [])


def apply_layout_preset_callback() -> None:
    """Update widget visibility when the preset changes."""

    layout = st.session_state.dashboard_layout

    if layout == "Focus Mode":
        preset = {
            "metrics": True,
            "timeline": False,
            "protocols": False,
            "services": False,
            "devices": False,
            "security": True,
        }
    elif layout == "Minimal":
        preset = {
            "metrics": True,
            "timeline": False,
            "protocols": False,
            "services": False,
            "devices": False,
            "security": False,
        }
    else:
        preset = WIDGET_DEFAULTS.copy()

    for name, visible in preset.items():
        st.session_state[f"widget_{name}"] = visible


def reset_layout_callback() -> None:
    """Reset the layout and widgets to their defaults."""

    st.session_state.dashboard_layout = "Default"
    apply_layout_preset_callback()


def get_controller() -> DashboardController:
    """Return the controller for this Streamlit session."""

    if "dashboard_controller" not in st.session_state:
        st.session_state.dashboard_controller = DashboardController()

    return st.session_state.dashboard_controller


def apply_dashboard_style() -> None:
    """Apply the dark dashboard theme."""

    st.markdown(
        """
        <style>
        .stApp {
            background:
                radial-gradient(
                    circle at top right,
                    rgba(0, 255, 200, 0.08),
                    transparent 35%
                ),
                radial-gradient(
                    circle at bottom left,
                    rgba(80, 100, 255, 0.08),
                    transparent 35%
                ),
                #080b12;
            color: #f5f7fa;
        }

        .block-container {
            padding-top: 2rem;
            padding-bottom: 2rem;
            max-width: 1600px;
        }

        .dashboard-title {
            font-size: 2.2rem;
            font-weight: 700;
            margin-bottom: 0.2rem;
        }

        .dashboard-subtitle {
            color: #9ca3af;
            font-size: 1rem;
            margin-bottom: 1.5rem;
        }

        .status-card {
            background: rgba(20, 25, 35, 0.85);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 14px;
            padding: 1.2rem;
            min-height: 110px;
        }

        .status-label {
            color: #9ca3af;
            font-size: 0.85rem;
            margin-bottom: 0.5rem;
        }

        .status-value {
            font-size: 1.8rem;
            font-weight: 700;
        }

        .monitoring-status {
            padding: 0.7rem 1rem;
            border-radius: 10px;
            margin-bottom: 1rem;
            background: rgba(20, 25, 35, 0.85);
        }

        .section-title {
            font-size: 1.25rem;
            font-weight: 600;
            margin-top: 1.5rem;
            margin-bottom: 0.8rem;
        }

        [data-testid="stSidebar"] {
            background: rgba(10, 14, 23, 0.98);
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def metric_card(label: str, value: str) -> None:
    """Display a KPI card."""

    st.markdown(
        f"""
        <div class="status-card">
            <div class="status-label">{label}</div>
            <div class="status-value">{value}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def create_protocol_chart(
    protocols: dict[str, int],
) -> go.Figure:
    """Create the protocol distribution chart."""

    figure = go.Figure(
        data=[
            go.Pie(
                labels=list(protocols.keys()),
                values=list(protocols.values()),
                hole=0.55,
            )
        ]
    )

    figure.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#f5f7fa"),
        margin=dict(l=10, r=10, t=10, b=10),
        legend=dict(orientation="h", y=-0.15),
    )

    return figure


def create_service_chart(
    services: list[tuple[str, int]],
) -> go.Figure:
    """Create the top services chart."""

    figure = go.Figure(
        data=[
            go.Bar(
                x=[name for name, _ in services],
                y=[count for _, count in services],
            )
        ]
    )

    figure.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#f5f7fa"),
        margin=dict(l=10, r=10, t=10, b=10),
        xaxis_title="Service",
        yaxis_title="Packets",
    )

    return figure


def create_traffic_timeline_chart(
    history: list[dict],
) -> go.Figure:
    """Create a timeline of observed packets per second."""

    times = [sample["time"] for sample in history]
    rates = [sample["packets_per_second"] for sample in history]

    figure = go.Figure(
        data=[
            go.Scatter(
                x=times,
                y=rates,
                mode="lines+markers",
                name="Packets per second",
                line=dict(width=2),
                fill="tozeroy",
            )
        ]
    )

    figure.update_layout(
        title="Network Activity",
        xaxis_title="Sample Time",
        yaxis_title="Packets / Second",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#f5f7fa"),
        margin=dict(l=10, r=10, t=45, b=10),
        showlegend=False,
    )

    figure.update_xaxes(showgrid=False)
    figure.update_yaxes(
        rangemode="tozero",
        gridcolor="rgba(255,255,255,0.08)",
    )

    return figure


def record_traffic_sample(
    state: DashboardState,
) -> list[dict]:
    """Save the latest traffic rate and retain only recent samples."""

    snapshot = state.get_dashboard_snapshot()
    traffic = snapshot["traffic"]

    history = st.session_state.traffic_timeline

    history.append(
        {
            "time": datetime.now().strftime("%H:%M:%S"),
            "packets_per_second": float(
                traffic.get("packets_per_second", 0.0)
            ),
        }
    )

    st.session_state.traffic_timeline = history[
        -MAX_TIMELINE_SAMPLES:
    ]

    return st.session_state.traffic_timeline


def render_header() -> None:
    """Render the dashboard title and subtitle."""

    st.markdown(
        """
        <div class="dashboard-title">
            🛡️ Network Sonification &amp; Security Monitor
        </div>
        <div class="dashboard-subtitle">
            Real-time network visibility, traffic analysis,
            security events and audio sonification
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_sidebar(
    controller: DashboardController,
) -> tuple[bool, int, dict[str, bool]]:
    """Render monitoring, audio, layout, and widget controls."""

    with st.sidebar:
        st.title("⚙️ Control Center")
        st.markdown("### Monitor")

        if controller.is_running():
            st.success("🟢 Monitoring Active")
        else:
            st.error("🔴 Monitoring Stopped")

        start_col, stop_col = st.columns(2)

        with start_col:
            if st.button("▶ Start", use_container_width=True):
                controller.start()
                st.rerun()

        with stop_col:
            if st.button("■ Stop", use_container_width=True):
                controller.stop()
                st.rerun()

        st.markdown("---")

        auto_refresh = st.toggle(
            "Auto Refresh",
            value=True,
            key="auto_refresh",
        )

        refresh_interval = st.slider(
            "Refresh Interval",
            min_value=1,
            max_value=10,
            value=2,
            key="refresh_interval",
        )

        st.markdown("---")
        st.markdown("### Sonification")

        audio_enabled = st.toggle(
            "Audio Enabled",
            value=False,
            key="audio_enabled",
        )

        volume = st.slider(
            "Volume",
            min_value=0.0,
            max_value=1.0,
            value=0.2,
            step=0.05,
            key="audio_volume",
        )

        controller.set_audio_enabled(audio_enabled)
        controller.set_audio_volume(volume)

        st.caption(
            "Enable audio to hear captured network traffic."
        )

        st.markdown("---")
        st.markdown("### Dashboard Layout")

        st.selectbox(
            "Layout Preset",
            ["Default", "Focus Mode", "Minimal"],
            key="dashboard_layout",
            on_change=apply_layout_preset_callback,
        )

        st.markdown("#### Customize Widgets")

        visibility = {}

        for name, label in WIDGET_LABELS.items():
            visibility[name] = st.checkbox(
                label,
                key=f"widget_{name}",
            )

        st.button(
            "↺ Reset Layout",
            use_container_width=True,
            on_click=reset_layout_callback,
        )

    return auto_refresh, refresh_interval, visibility


def render_dashboard(
    state: DashboardState,
    visibility: dict[str, bool],
    timeline_history: list[dict],
) -> None:
    """Render the panels enabled by the user."""

    snapshot = state.get_dashboard_snapshot()

    traffic = snapshot["traffic"]
    protocols = snapshot["protocols"]
    services = snapshot["top_services"]

    if visibility["metrics"]:
        columns = st.columns(4)

        with columns[0]:
            metric_card(
                "Total Packets",
                f"{traffic['total_packets']:,}",
            )

        with columns[1]:
            metric_card(
                "Total Bytes",
                f"{traffic['total_bytes']:,}",
            )

        with columns[2]:
            metric_card(
                "Packets / Second",
                f"{traffic['packets_per_second']:.2f}",
            )

        with columns[3]:
            metric_card(
                "Observed Devices",
                str(snapshot["device_count"]),
            )

    if visibility["timeline"]:
        st.markdown(
            '<div class="section-title">📈 Live Traffic Timeline</div>',
            unsafe_allow_html=True,
        )

        if timeline_history:
            st.plotly_chart(
                create_traffic_timeline_chart(timeline_history),
                use_container_width=True,
            )
        else:
            st.info("Waiting for traffic samples.")

    show_protocols = visibility["protocols"]
    show_services = visibility["services"]

    if show_protocols or show_services:
        st.markdown(
            '<div class="section-title">📊 Traffic Analysis</div>',
            unsafe_allow_html=True,
        )

        chart_columns = st.columns(
            int(show_protocols) + int(show_services)
        )
        column_index = 0

        if show_protocols:
            with chart_columns[column_index]:
                st.subheader("Protocol Distribution")

                if protocols:
                    st.plotly_chart(
                        create_protocol_chart(protocols),
                        use_container_width=True,
                    )
                else:
                    st.info("No protocol traffic recorded yet.")

            column_index += 1

        if show_services:
            with chart_columns[column_index]:
                st.subheader("Top Services")

                if services:
                    st.plotly_chart(
                        create_service_chart(services),
                        use_container_width=True,
                    )
                else:
                    st.info("No services recorded yet.")

    if visibility["devices"]:
        st.markdown(
            '<div class="section-title">💻 Observed Devices</div>',
            unsafe_allow_html=True,
        )

        devices = snapshot["devices"]

        if devices:
            device_rows = []

            for device in devices:
                first_seen = device.get("first_seen")
                last_seen = device.get("last_seen")

                device_rows.append(
                    {
                        "IP Address": device.get("ip"),
                        "MAC Address": device.get("mac"),
                        "Packets": device.get("packet_count", 0),
                        "First Seen": (
                            first_seen.strftime("%H:%M:%S")
                            if first_seen
                            else "—"
                        ),
                        "Last Seen": (
                            last_seen.strftime("%H:%M:%S")
                            if last_seen
                            else "—"
                        ),
                    }
                )

            st.dataframe(
                device_rows,
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No local devices have been observed yet.")

    if visibility["security"]:
        st.markdown(
            '<div class="section-title">🚨 Security Events</div>',
            unsafe_allow_html=True,
        )

        events = snapshot["security_events"]

        if events:
            event_rows = [
                {
                    "Time": event.timestamp.strftime("%H:%M:%S"),
                    "Severity": event.severity,
                    "Type": event.event_type,
                    "Message": event.message,
                }
                for event in events
            ]

            st.dataframe(
                event_rows,
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.success("No security events detected.")


def main() -> None:
    """Run the live network dashboard."""

    initialize_dashboard_preferences()
    apply_dashboard_style()

    controller = get_controller()

    render_header()

    auto_refresh, refresh_interval, visibility = render_sidebar(
        controller
    )

    @st.fragment(
        run_every=refresh_interval if auto_refresh else None
    )
    def live_dashboard() -> None:
        state = controller.get_state()

        # Add timeline samples only while packet monitoring is active.
        # Preserve the last samples while the dashboard auto-refreshes
        # after monitoring has been stopped.
        if controller.is_running():
            timeline_history = record_traffic_sample(state)
        else:
            timeline_history = st.session_state.traffic_timeline

        if controller.is_running():
            st.markdown(
                """
                <div class="monitoring-status">
                    🟢 Live monitoring is active.
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                """
                <div class="monitoring-status">
                    🔴 Monitoring is stopped. Press Start to begin capture.
                </div>
                """,
                unsafe_allow_html=True,
            )

        render_dashboard(
            state,
            visibility,
            timeline_history,
        )

    live_dashboard()


if __name__ == "__main__":
    main()

