"""Export offline capture analysis reports to CSV."""
import csv
import json
from pathlib import Path
from typing import Any


def export_report_csv(report: dict[str, Any], output_path: str | Path) -> Path:
    """Write a readable key/value CSV report and return its path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["metric", "value"])

        for key, value in report.items():
            if isinstance(value, (dict, list, tuple)):
                value = json.dumps(value, ensure_ascii=False)
            writer.writerow([key, value])

    return path


def report_csv_bytes(report: dict[str, Any]) -> bytes:
    """Return a CSV report in memory for dashboard downloads."""
    import io

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["metric", "value"])

    for key, value in report.items():
        if isinstance(value, (dict, list, tuple)):
            value = json.dumps(value, ensure_ascii=False)
        writer.writerow([key, value])

    return buffer.getvalue().encode("utf-8")
