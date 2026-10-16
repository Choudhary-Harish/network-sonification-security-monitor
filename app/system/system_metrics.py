"""Local CPU and memory metrics for the dashboard."""
from typing import Any


def get_system_metrics() -> dict[str, Any]:
    """Return CPU and RAM usage percentages from the local machine."""
    try:
        import psutil
    except ImportError as exc:
        raise RuntimeError(
            "psutil is required. Install it with: pip install psutil"
        ) from exc

    memory = psutil.virtual_memory()
    return {
        "cpu_percent": float(psutil.cpu_percent(interval=0.2)),
        "memory_percent": float(memory.percent),
        "memory_used_gb": round(memory.used / (1024 ** 3), 2),
        "memory_total_gb": round(memory.total / (1024 ** 3), 2),
    }
