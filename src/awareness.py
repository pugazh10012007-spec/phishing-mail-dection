from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Sequence

from .detector import INDICATOR_LABELS


PREVENTION_TIPS = {
    "spoofed_sender_domain": "Check the sender domain carefully. Real organizations use their official domain, not look-alike domains.",
    "urgent_language": "Do not rush. Legitimate teams allow time and do not force instant action through fear.",
    "credential_request": "Never share passwords, OTPs, or sensitive personal information through email links or replies.",
    "suspicious_link": "Hover over links and confirm the real domain before clicking. If unsure, open the official website manually.",
    "risky_attachment": "Do not open unexpected ZIP, macro-enabled, or executable attachments.",
    "payment_request": "Verify payment or gift card requests via a known phone number or internal chat before acting.",
    "generic_greeting": "Be extra careful when emails avoid using your real name and context.",
}


def _build_risk_summary(summary: Dict[str, Any]) -> List[str]:
    risk = summary["risk_breakdown"]
    return [
        f"- Low risk: **{risk['Low']}**",
        f"- Medium risk: **{risk['Medium']}**",
        f"- High risk: **{risk['High']}**",
        f"- Critical risk: **{risk['Critical']}**",
    ]


def _high_risk_examples(results: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    risky = [item for item in results if item["risk_level"] in {"High", "Critical"}]
    return risky[:3]


def build_awareness_document(
    results: Sequence[Dict[str, Any]], summary: Dict[str, Any]
) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines: List[str] = [
        "# Phishing Awareness Report",
        f"_Generated on {generated_at}_",
        "",
        "## Why this report matters",
        "Phishing emails trick people into clicking harmful links, opening infected files, or sharing private information. This report explains the warning signs in simple language and gives practical safety steps.",
        "",
        "## Analysis snapshot",
        f"- Total emails analyzed: **{summary['total_emails']}**",
    ]

    accuracy = summary.get("detection_accuracy_percent")
    if accuracy is not None:
        lines.append(f"- Label match in sample set: **{accuracy}%**")

    lines.append("")
    lines.append("### Risk distribution")
    lines.extend(_build_risk_summary(summary))
    lines.append("")
    lines.append("## Most common phishing indicators in this dataset")

    top_indicators = summary.get("top_indicators", [])
    if not top_indicators:
        lines.append("- No repeated phishing indicators were found.")
    else:
        for item in top_indicators:
            key = item["key"]
            title = INDICATOR_LABELS.get(key, key)
            lines.append(f"- **{title}** appeared in **{item['count']}** email(s).")
            tip = PREVENTION_TIPS.get(key)
            if tip:
                lines.append(f"  - What to do: {tip}")

    lines.extend(
        [
            "",
            "## Real-world style examples from the analyzed emails",
        ]
    )

    examples = _high_risk_examples(results)
    if not examples:
        lines.append("- No high-risk examples in this run.")
    else:
        for item in examples:
            lines.extend(
                [
                    f"### {item['subject']}",
                    f"- Why it is risky: {item['plain_language_summary']}",
                    f"- Safe response: {item['recommended_action']}",
                ]
            )

    lines.extend(
        [
            "",
            "## 5-step anti-phishing routine (non-technical)",
            "1. **Pause first.** Never act quickly on urgent email requests.",
            "2. **Check the sender.** Read the domain after `@` carefully.",
            "3. **Inspect links before clicking.** If unsure, visit the site directly from your browser bookmarks.",
            "4. **Never share passwords/OTPs in email.** Legitimate teams do not ask for these over email.",
            "5. **Report suspicious emails immediately.** Quick reporting protects everyone in your organization.",
            "",
            "## If someone already clicked a suspicious link",
            "- Disconnect from critical systems if possible.",
            "- Change passwords immediately from a trusted device.",
            "- Inform the IT/security team right away.",
            "- Monitor accounts for unusual activity.",
        ]
    )

    return "\n".join(lines) + "\n"
