from __future__ import annotations

import json
from pathlib import Path
from typing import Dict


PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_FILE = PROJECT_ROOT / "config" / "detector_config.json"

DEFAULT_INDICATOR_WEIGHTS: Dict[str, int] = {
    "spoofed_sender_domain": 22,
    "urgent_language": 12,
    "credential_request": 20,
    "suspicious_link": 22,
    "risky_attachment": 20,
    "payment_request": 25,
    "generic_greeting": 8,
}

DEFAULT_RISK_THRESHOLDS: Dict[str, int] = {
    "Critical": 70,
    "High": 45,
    "Medium": 20,
}


def _safe_int(value: object, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(0, parsed)


def load_detector_config() -> Dict[str, Dict[str, int]]:
    if not CONFIG_FILE.exists():
        return {
            "indicator_weights": dict(DEFAULT_INDICATOR_WEIGHTS),
            "risk_thresholds": dict(DEFAULT_RISK_THRESHOLDS),
        }

    try:
        parsed = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except Exception:
        parsed = {}

    raw_weights = parsed.get("indicator_weights", {})
    raw_thresholds = parsed.get("risk_thresholds", {})

    indicator_weights = {
        key: _safe_int(raw_weights.get(key), default)
        for key, default in DEFAULT_INDICATOR_WEIGHTS.items()
    }
    risk_thresholds = {
        key: _safe_int(raw_thresholds.get(key), default)
        for key, default in DEFAULT_RISK_THRESHOLDS.items()
    }

    critical = max(
        risk_thresholds["Critical"],
        risk_thresholds["High"],
        risk_thresholds["Medium"],
    )
    high = min(risk_thresholds["High"], critical)
    medium = min(risk_thresholds["Medium"], high)

    return {
        "indicator_weights": indicator_weights,
        "risk_thresholds": {
            "Critical": critical,
            "High": high,
            "Medium": medium,
        },
    }
