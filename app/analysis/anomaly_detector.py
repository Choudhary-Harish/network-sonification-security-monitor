"""Simple explainable heuristics for offline traffic reports."""
from typing import Any


def detect_anomalies(
    report: dict[str, Any],
    packets_per_second_threshold: float = 1000.0,
    port_activity_threshold: int = 100,
    packet_count_threshold: int = 5000,
) -> list[dict[str, Any]]:
    """Return heuristic flags; these are indicators, not proof of an attack."""
    findings = []
    rate = float(report.get("packets_per_second", 0) or 0)
    packet_count = int(report.get("total_packets", 0) or 0)

    if rate > packets_per_second_threshold:
        findings.append({
            "type": "high_packet_rate",
            "severity": "medium",
            "message": (
                f"Packet rate {rate:.2f} packets/sec exceeds "
                f"{packets_per_second_threshold:.2f}."
            ),
        })

    if packet_count > packet_count_threshold:
        findings.append({
            "type": "high_capture_volume",
            "severity": "low",
            "message": (
                f"Capture contains {packet_count} packets; review traffic "
                "volume and capture duration."
            ),
        })

    for port, count in report.get("top_ports", []):
        if int(count) > port_activity_threshold:
            findings.append({
                "type": "high_port_activity",
                "severity": "medium",
                "port": int(port),
                "count": int(count),
                "message": (
                    f"Port {port} appears {count} times in the capture."
                ),
            })

    if not findings:
        findings.append({
            "type": "no_heuristic_flags",
            "severity": "info",
            "message": (
                "No configured heuristic thresholds were exceeded. "
                "This does not guarantee the capture is benign."
            ),
        })

    return findings
