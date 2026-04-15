from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlparse
from .detector_config import load_detector_config


BRAND_DOMAINS: Dict[str, List[str]] = {
    "microsoft": ["microsoft.com", "office.com", "outlook.com", "microsoftonline.com"],
    "google": ["google.com", "gmail.com", "docs.google.com", "drive.google.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "paypal": ["paypal.com"],
    "dhl": ["dhl.com"],
    "apple": ["apple.com"],
    "bank of america": ["bankofamerica.com"],
    "company": ["company.com"],
}

INTERNAL_SAFE_DOMAINS = {"company.com", "status.company.com", "intranet.company.com"}

URGENCY_PHRASES = [
    "urgent",
    "immediate action",
    "within 2 hours",
    "suspended",
    "final warning",
    "act now",
    "deadline today",
]

CREDENTIAL_PHRASES = [
    "verify your account",
    "confirm your password",
    "login to continue",
    "re-enter your credentials",
    "bank details",
    "security code",
    "otp",
    "cvv",
    "social security",
    "aadhaar",
]

MONEY_REQUEST_PHRASES = [
    "gift card",
    "wire transfer",
    "send payment",
    "purchase cards",
    "share the code",
    "transaction pending",
]

GENERIC_GREETINGS = [
    "dear user",
    "dear customer",
    "dear valued customer",
    "dear account holder",
]

SUSPICIOUS_ATTACHMENT_EXTENSIONS = {
    ".zip",
    ".exe",
    ".js",
    ".scr",
    ".iso",
    ".html",
    ".htm",
    ".docm",
    ".xlsm",
    ".rar",
    ".7z",
}

INDICATOR_LABELS = {
    "spoofed_sender_domain": "Spoofed sender/domain mismatch",
    "urgent_language": "Urgent or threatening language",
    "credential_request": "Sensitive information request",
    "suspicious_link": "Suspicious link",
    "risky_attachment": "Risky attachment type",
    "payment_request": "Unexpected payment or gift card request",
    "generic_greeting": "Generic greeting",
}

CONFIG = load_detector_config()
INDICATOR_WEIGHTS: Dict[str, int] = CONFIG["indicator_weights"]
RISK_THRESHOLDS: Dict[str, int] = CONFIG["risk_thresholds"]


@dataclass(frozen=True)
class IndicatorMatch:
    key: str
    weight: int
    evidence: str
    plain_explanation: str

    @property
    def title(self) -> str:
        return INDICATOR_LABELS.get(self.key, self.key)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "title": self.title,
            "weight": self.weight,
            "evidence": self.evidence,
            "plain_explanation": self.plain_explanation,
        }


def _normalize_domain(domain: str) -> str:
    value = domain.lower().strip()
    if value.startswith("www."):
        return value[4:]
    return value


def _domain_from_email(email: str) -> str:
    if "@" not in email:
        return ""
    return _normalize_domain(email.split("@", 1)[1])


def _domain_from_url(url: str) -> str:
    source = url if "://" in url else f"https://{url}"
    parsed = urlparse(source)
    return _normalize_domain(parsed.netloc.split(":")[0])


def _extract_urls(text: str) -> List[str]:
    return re.findall(r"https?://[^\s)>\]]+", text, flags=re.IGNORECASE)


def _find_brand_mentions(text: str) -> List[str]:
    lower_text = text.lower()
    return [brand for brand in BRAND_DOMAINS if brand in lower_text]


def _phrase_hits(text: str, phrases: Sequence[str]) -> List[str]:
    lower_text = text.lower()
    return [phrase for phrase in phrases if phrase in lower_text]


def _looks_suspicious_domain(domain: str) -> bool:
    suspicious_tokens = [
        "secure-login",
        "security-check",
        "verify-account",
        "account-update",
        "payment",
        "auth",
        "support-mail",
        "billing-alert",
    ]
    if any(token in domain for token in suspicious_tokens):
        return True

    if domain.count("-") >= 2 and not any(
        domain.endswith(safe_domain) for safe_domain in INTERNAL_SAFE_DOMAINS
    ):
        return True

    return False


def _build_indicator(key: str, evidence: str, plain_explanation: str) -> IndicatorMatch:
    return IndicatorMatch(
        key=key,
        weight=INDICATOR_WEIGHTS.get(key, 0),
        evidence=evidence,
        plain_explanation=plain_explanation,
    )


def _check_spoofed_sender(sample: Dict[str, Any]) -> Optional[IndicatorMatch]:
    sender_domain = _domain_from_email(sample.get("from_email", ""))
    if not sender_domain:
        return None

    context_text = " ".join(
        [
            sample.get("from_name", ""),
            sample.get("subject", ""),
            sample.get("body", ""),
        ]
    )
    brands = _find_brand_mentions(context_text)

    for brand in brands:
        official_domains = BRAND_DOMAINS.get(brand, [])
        if official_domains and not any(
            sender_domain.endswith(domain) for domain in official_domains
        ):
            return IndicatorMatch(
                key="spoofed_sender_domain",
                weight=INDICATOR_WEIGHTS.get("spoofed_sender_domain", 22),
                evidence=(
                    f"Email references {brand.title()} but sender domain is "
                    f"'{sender_domain}'."
                ),
                plain_explanation=(
                    "The email says it is from a known company, but the sender "
                    "address does not match that company's real domain."
                ),
            )

    trusted_domains = [_normalize_domain(x) for x in sample.get("trusted_domains", [])]
    if trusted_domains and not any(sender_domain.endswith(x) for x in trusted_domains):
        return _build_indicator(
            key="spoofed_sender_domain",
            evidence=(
                f"Sender domain '{sender_domain}' does not match expected domains "
                f"{trusted_domains}."
            ),
            plain_explanation=(
                "The sender address is different from the normal domain used for this "
                "kind of message."
            ),
        )

    return None


def _check_urgent_language(sample: Dict[str, Any]) -> Optional[IndicatorMatch]:
    text = " ".join([sample.get("subject", ""), sample.get("body", "")])
    hits = _phrase_hits(text, URGENCY_PHRASES)
    if not hits:
        return None

    return _build_indicator(
        key="urgent_language",
        evidence=f"Urgent language detected: {', '.join(hits[:3])}.",
        plain_explanation=(
            "The message uses pressure and urgency to make you act without thinking."
        ),
    )


def _check_credential_request(sample: Dict[str, Any]) -> Optional[IndicatorMatch]:
    text = " ".join([sample.get("subject", ""), sample.get("body", "")])
    hits = _phrase_hits(text, CREDENTIAL_PHRASES)
    if not hits:
        return None

    return _build_indicator(
        key="credential_request",
        evidence=f"Sensitive data request phrases found: {', '.join(hits[:3])}.",
        plain_explanation=(
            "The email asks for private login or personal details that should not be "
            "shared through email."
        ),
    )


def _check_suspicious_links(sample: Dict[str, Any]) -> Optional[IndicatorMatch]:
    body = sample.get("body", "")
    links = list(dict.fromkeys(sample.get("links", []) + _extract_urls(body)))
    if not links:
        return None

    context_text = " ".join([sample.get("from_name", ""), sample.get("subject", ""), body])
    brands = _find_brand_mentions(context_text)

    allowed_domains = set(_normalize_domain(x) for x in sample.get("trusted_domains", []))
    for brand in brands:
        allowed_domains.update(BRAND_DOMAINS.get(brand, []))
    allowed_domains.update(INTERNAL_SAFE_DOMAINS)

    reasons: List[str] = []
    for link in links:
        domain = _domain_from_url(link)
        if not domain:
            continue

        if link.lower().startswith("http://"):
            reasons.append(f"'{link}' uses insecure HTTP.")

        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", domain):
            reasons.append(f"'{link}' points to a raw IP address.")

        if _looks_suspicious_domain(domain):
            reasons.append(f"'{domain}' matches common phishing domain patterns.")

        if allowed_domains and not any(domain.endswith(allowed) for allowed in allowed_domains):
            reasons.append(f"'{domain}' is outside expected trusted domains.")

    if not reasons:
        return None

    return _build_indicator(
        key="suspicious_link",
        evidence=" ".join(reasons[:3]),
        plain_explanation=(
            "The email includes a link that does not look like an official or trusted site."
        ),
    )


def _check_risky_attachment(sample: Dict[str, Any]) -> Optional[IndicatorMatch]:
    attachments = sample.get("attachments", [])
    risky = [
        name
        for name in attachments
        if Path(name).suffix.lower() in SUSPICIOUS_ATTACHMENT_EXTENSIONS
    ]
    if not risky:
        return None

    return _build_indicator(
        key="risky_attachment",
        evidence=f"Risky attachment types: {', '.join(risky[:3])}.",
        plain_explanation=(
            "The email carries an attachment type often used to install malware."
        ),
    )


def _check_payment_request(sample: Dict[str, Any]) -> Optional[IndicatorMatch]:
    text = " ".join([sample.get("subject", ""), sample.get("body", "")])
    hits = _phrase_hits(text, MONEY_REQUEST_PHRASES)
    if not hits:
        return None

    return _build_indicator(
        key="payment_request",
        evidence=f"Money-related pressure terms found: {', '.join(hits[:3])}.",
        plain_explanation=(
            "The sender asks for money or gift cards unexpectedly, which is a common scam tactic."
        ),
    )


def _check_generic_greeting(sample: Dict[str, Any]) -> Optional[IndicatorMatch]:
    body = sample.get("body", "").lower()
    hits = [phrase for phrase in GENERIC_GREETINGS if phrase in body]
    if not hits:
        return None

    return _build_indicator(
        key="generic_greeting",
        evidence=f"Generic greeting found: {', '.join(hits[:2])}.",
        plain_explanation=(
            "The email uses a generic greeting instead of your real name."
        ),
    )


INDICATOR_CHECKS = [
    _check_spoofed_sender,
    _check_urgent_language,
    _check_credential_request,
    _check_suspicious_links,
    _check_risky_attachment,
    _check_payment_request,
    _check_generic_greeting,
]


def _risk_level(score: int) -> str:
    if score >= RISK_THRESHOLDS["Critical"]:
        return "Critical"
    if score >= RISK_THRESHOLDS["High"]:
        return "High"
    if score >= RISK_THRESHOLDS["Medium"]:
        return "Medium"
    return "Low"


def _attack_type(indicator_keys: Sequence[str]) -> str:
    keys = set(indicator_keys)
    if "payment_request" in keys:
        return "Financial scam / business email compromise"
    if "risky_attachment" in keys:
        return "Malware delivery attempt"
    if "credential_request" in keys or "suspicious_link" in keys:
        return "Credential theft attempt"
    if "spoofed_sender_domain" in keys:
        return "Brand impersonation attempt"
    return "No strong attack pattern"


def _recommended_action(risk: str) -> str:
    if risk in {"High", "Critical"}:
        return "Do not click anything, do not reply, and report this email to your security/helpdesk team immediately."
    if risk == "Medium":
        return "Pause and verify with the sender through a trusted channel before taking any action."
    return "No major red flags, but still verify unexpected requests before sharing information."


def _plain_summary(matches: Sequence[IndicatorMatch], risk: str, attack_type: str) -> str:
    if not matches:
        return (
            "This email appears low risk because no strong phishing warning signs were detected."
        )

    reasons = " ".join(match.plain_explanation for match in matches[:2])
    return (
        f"This email is {risk.lower()} risk and looks like a {attack_type.lower()}. "
        f"{reasons}"
    )


def analyze_email(sample: Dict[str, Any]) -> Dict[str, Any]:
    matches: List[IndicatorMatch] = []
    for detector in INDICATOR_CHECKS:
        indicator = detector(sample)
        if indicator:
            matches.append(indicator)

    score = min(100, sum(item.weight for item in matches))
    risk = _risk_level(score)
    indicator_keys = [match.key for match in matches]
    likely_attack_type = _attack_type(indicator_keys)
    predicted_label = "phishing" if risk in {"High", "Critical"} else "legitimate"
    expected_label = str(sample.get("label", "unknown")).lower()

    return {
        "id": sample.get("id", "unknown"),
        "label": expected_label,
        "from_name": sample.get("from_name", ""),
        "from_email": sample.get("from_email", ""),
        "subject": sample.get("subject", ""),
        "score": score,
        "risk_level": risk,
        "likely_attack_type": likely_attack_type,
        "triggered_indicators": [match.to_dict() for match in matches],
        "plain_language_summary": _plain_summary(matches, risk, likely_attack_type),
        "recommended_action": _recommended_action(risk),
        "predicted_label": predicted_label,
        "is_suspicious": risk in {"High", "Critical"},
    }


def summarize_dataset(results: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    risk_counter: Counter[str] = Counter()
    indicator_counter: Counter[str] = Counter()
    attack_counter: Counter[str] = Counter()

    total_labeled = 0
    correct_labeled = 0

    for result in results:
        risk_counter[result["risk_level"]] += 1
        attack_counter[result["likely_attack_type"]] += 1

        for indicator in result["triggered_indicators"]:
            indicator_counter[indicator["key"]] += 1

        if result["label"] in {"phishing", "legitimate"}:
            total_labeled += 1
            if result["label"] == result["predicted_label"]:
                correct_labeled += 1

    top_indicators = [
        {"key": key, "title": INDICATOR_LABELS.get(key, key), "count": count}
        for key, count in indicator_counter.most_common(5)
    ]

    risk_breakdown = {
        "Low": risk_counter.get("Low", 0),
        "Medium": risk_counter.get("Medium", 0),
        "High": risk_counter.get("High", 0),
        "Critical": risk_counter.get("Critical", 0),
    }

    accuracy = (
        round((correct_labeled / total_labeled) * 100, 2) if total_labeled else None
    )

    return {
        "total_emails": len(results),
        "risk_breakdown": risk_breakdown,
        "attack_type_breakdown": dict(attack_counter),
        "top_indicators": top_indicators,
        "detection_accuracy_percent": accuracy,
    }
