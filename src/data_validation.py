from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence


REQUIRED_KEYS: Sequence[str] = (
    "id",
    "label",
    "from_name",
    "from_email",
    "subject",
    "body",
    "links",
    "attachments",
    "trusted_domains",
)

ALLOWED_LABELS = {"phishing", "legitimate", "unknown"}
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DOMAIN_PATTERN = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$", flags=re.IGNORECASE)


class SampleValidationError(ValueError):
    """Raised when sample payload validation fails."""


def _context(index: Optional[int]) -> str:
    return f"Sample #{index + 1}" if index is not None else "Sample"


def _require_mapping(raw: Any, index: Optional[int] = None) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise SampleValidationError(f"{_context(index)} must be an object.")
    return raw


def _require_string(
    sample: Mapping[str, Any], key: str, *, index: Optional[int] = None
) -> str:
    value = sample.get(key, "")
    if not isinstance(value, str):
        raise SampleValidationError(f"{_context(index)} field '{key}' must be a string.")
    return value.strip()


def _normalize_string_list(
    sample: Mapping[str, Any], key: str, *, index: Optional[int] = None
) -> List[str]:
    value = sample.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list):
        raise SampleValidationError(f"{_context(index)} field '{key}' must be a list.")

    normalized: List[str] = []
    for item in value:
        if not isinstance(item, str):
            raise SampleValidationError(
                f"{_context(index)} field '{key}' must contain only strings."
            )
        cleaned = item.strip()
        if cleaned:
            normalized.append(cleaned)
    return normalized


def normalize_sample(raw: Any, *, index: Optional[int] = None) -> Dict[str, Any]:
    sample = _require_mapping(raw, index=index)
    missing = [key for key in REQUIRED_KEYS if key not in sample]
    if missing:
        raise SampleValidationError(
            f"{_context(index)} is missing required field(s): {', '.join(missing)}."
        )

    normalized = {
        "id": _require_string(sample, "id", index=index),
        "label": _require_string(sample, "label", index=index).lower(),
        "from_name": _require_string(sample, "from_name", index=index),
        "from_email": _require_string(sample, "from_email", index=index).lower(),
        "subject": _require_string(sample, "subject", index=index),
        "body": _require_string(sample, "body", index=index),
        "links": _normalize_string_list(sample, "links", index=index),
        "attachments": _normalize_string_list(sample, "attachments", index=index),
        "trusted_domains": _normalize_string_list(sample, "trusted_domains", index=index),
    }

    if not normalized["id"]:
        raise SampleValidationError(f"{_context(index)} field 'id' cannot be empty.")
    if normalized["label"] not in ALLOWED_LABELS:
        allowed = ", ".join(sorted(ALLOWED_LABELS))
        raise SampleValidationError(
            f"{_context(index)} field 'label' must be one of: {allowed}."
        )
    if normalized["from_email"] and not EMAIL_PATTERN.fullmatch(normalized["from_email"]):
        raise SampleValidationError(
            f"{_context(index)} field 'from_email' must be a valid email address."
        )

    for domain in normalized["trusted_domains"]:
        if not DOMAIN_PATTERN.fullmatch(domain):
            raise SampleValidationError(
                f"{_context(index)} has invalid trusted domain '{domain}'."
            )

    return normalized


def validate_dataset(raw: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw, list):
        raise SampleValidationError("Dataset must be a JSON array of email samples.")
    if not raw:
        raise SampleValidationError("Dataset is empty; add at least one sample.")
    return [normalize_sample(sample, index=i) for i, sample in enumerate(raw)]


def load_and_validate_samples(path: Path) -> List[Dict[str, Any]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise SampleValidationError(
            f"Invalid JSON in '{path}': {error.msg} (line {error.lineno})."
        ) from error
    return validate_dataset(raw)
