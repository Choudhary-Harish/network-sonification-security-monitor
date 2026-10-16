import csv

from app.analysis.anomaly_detector import detect_anomalies
from app.analysis.report_exporter import export_report_csv, report_csv_bytes
from app.system.system_metrics import get_system_metrics


def test_csv_export_writes_report(tmp_path):
    report = {
        "total_packets": 12,
        "protocol_counts": {"TCP": 8, "UDP": 4},
        "top_ports": [(443, 8)],
    }
    output = export_report_csv(report, tmp_path / "report.csv")

    with output.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))

    assert rows[0] == ["metric", "value"]
    assert ["total_packets", "12"] in rows
    assert any(row[0] == "protocol_counts" for row in rows)


def test_csv_download_bytes_are_generated():
    content = report_csv_bytes({"total_packets": 2})
    assert b"metric,value" in content
    assert b"total_packets,2" in content


def test_anomaly_detector_flags_high_packet_rate_and_port_activity():
    report = {
        "packets_per_second": 1500,
        "total_packets": 20,
        "top_ports": [(4444, 101)],
    }
    findings = detect_anomalies(report)
    kinds = {finding["type"] for finding in findings}

    assert "high_packet_rate" in kinds
    assert "high_port_activity" in kinds


def test_anomaly_detector_returns_info_when_thresholds_not_exceeded():
    findings = detect_anomalies({
        "packets_per_second": 2,
        "total_packets": 5,
        "top_ports": [(443, 3)],
    })
    assert len(findings) == 1
    assert findings[0]["type"] == "no_heuristic_flags"


def test_system_metrics_have_expected_fields():
    metrics = get_system_metrics()
    assert 0 <= metrics["cpu_percent"] <= 100
    assert 0 <= metrics["memory_percent"] <= 100
    assert metrics["memory_total_gb"] > 0
    assert metrics["memory_used_gb"] >= 0
