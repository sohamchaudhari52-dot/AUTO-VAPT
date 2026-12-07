from datetime import datetime, timezone
from typing import Dict, Optional


def utc_timestamp() -> str:
    """Return current UTC timestamp in ISO-8601 Z format."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def get_header_ci(headers: Dict[str, str], name: str) -> Optional[str]:
    """Perform case-insensitive lookup in an HTTP headers dictionary."""
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def normalize_url(target: str, default_scheme: str = "http") -> str:
    """Ensure target includes a URL scheme."""
    if "://" in target:
        return target
    return f"{default_scheme}://{target}"
