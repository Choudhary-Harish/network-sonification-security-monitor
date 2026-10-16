import pandas as pd
import streamlit as st


def render_packet_log(controller, limit: int = 100) -> None:
    """Display recently captured packets."""

    st.markdown("### 📡 Live Packet Activity")

    packets = controller.get_recent_packets(limit)

    if not packets:
        st.info("No packets captured yet. Start monitoring to populate this table.")
        return

    dataframe = pd.DataFrame(packets)

    dataframe = dataframe.rename(
        columns={
            "timestamp": "Time",
            "source": "Source IP",
            "destination": "Destination IP",
            "protocol": "Protocol",
            "source_port": "Source Port",
            "destination_port": "Destination Port",
            "size": "Size (bytes)",
        }
    )

    st.dataframe(
        dataframe,
        use_container_width=True,
        hide_index=True,
        height=350,
    )

    st.caption(
        f"Showing {len(packets)} most recent captured packets "
        "(in-memory history)."
    )
