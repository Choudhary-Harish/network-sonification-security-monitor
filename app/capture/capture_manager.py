"""Utilities for safely listing saved packet capture files."""

from pathlib import Path
from datetime import datetime
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CAPTURE_DIR = PROJECT_ROOT / "captures"

SUPPORTED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}


def list_captures(
    capture_dir: str | Path = DEFAULT_CAPTURE_DIR,
) -> list[dict[str, Any]]:
    """Return metadata for supported capture files in one directory."""

    directory = Path(capture_dir).expanduser().resolve()

    if not directory.exists() or not directory.is_dir():
        return []

    captures = []

    for path in directory.iterdir():
        if not path.is_file() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue

        try:
            stat = path.stat()
        except OSError:
            continue

        captures.append(
            {
                "name": path.name,
                "path": str(path.resolve()),
                "size_bytes": stat.st_size,
                "size_mb": round(stat.st_size / (1024 * 1024), 2),
                "modified_timestamp": stat.st_mtime,
                "modified": datetime.fromtimestamp(
                    stat.st_mtime
                ).strftime("%Y-%m-%d %H:%M:%S"),
                "extension": path.suffix.lower(),
            }
        )

    return sorted(
        captures,
        key=lambda capture: capture["modified_timestamp"],
        reverse=True,
    )


def resolve_capture(
    filename: str,
    capture_dir: str | Path = DEFAULT_CAPTURE_DIR,
) -> Path:
    """Resolve a capture filename while preventing directory traversal."""

    if not filename or Path(filename).name != filename:
        raise ValueError("Provide a capture filename, not a path.")

    directory = Path(capture_dir).expanduser().resolve()
    candidate = (directory / filename).resolve()

    if candidate.parent != directory:
        raise ValueError("Capture must be inside the capture directory.")

    if candidate.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError("Unsupported capture file extension.")

    if not candidate.is_file():
        raise FileNotFoundError(f"Capture not found: {filename}")

    return candidate
