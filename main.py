from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from src.awareness import build_awareness_document
from src.data_validation import load_and_validate_samples
from src.detector import analyze_email, summarize_dataset


PROJECT_ROOT = Path(__file__).resolve().parent
DATA_FILE = PROJECT_ROOT / "data" / "email_samples.json"
OUTPUT_DIR = PROJECT_ROOT / "output"


def _print_console_summary(results: List[Dict[str, Any]], summary: Dict[str, Any]) -> None:
    print("\nPhishing Email Detection & Awareness System")
    print("=" * 52)
    print(f"Emails analyzed: {summary['total_emails']}")
    breakdown = summary["risk_breakdown"]
    print(
        "Risk breakdown: "
        f"Low={breakdown['Low']} | Medium={breakdown['Medium']} | "
        f"High={breakdown['High']} | Critical={breakdown['Critical']}"
    )

    accuracy = summary.get("detection_accuracy_percent")
    if accuracy is not None:
        print(f"Label match on samples: {accuracy}%")

    print("\nPer-email findings:")
    for result in results:
        print(f"\n[{result['risk_level']}] {result['id']} - {result['subject']}")
        if result["triggered_indicators"]:
            indicator_titles = ", ".join(
                item["title"] for item in result["triggered_indicators"][:3]
            )
        else:
            indicator_titles = "No major red flags"
        print(f"Indicators: {indicator_titles}")
        print(f"Plain explanation: {result['plain_language_summary']}")
        print(f"Recommended action: {result['recommended_action']}")

    print("\nGenerated files:")
    print(f"- {OUTPUT_DIR / 'analysis_results.json'}")
    print(f"- {OUTPUT_DIR / 'awareness_report.md'}")


def main() -> None:
    samples = load_and_validate_samples(DATA_FILE)
    results = [analyze_email(sample) for sample in samples]
    summary = summarize_dataset(results)

    OUTPUT_DIR.mkdir(exist_ok=True)
    analysis_payload = {"summary": summary, "results": results}
    (OUTPUT_DIR / "analysis_results.json").write_text(
        json.dumps(analysis_payload, indent=2), encoding="utf-8"
    )

    awareness_doc = build_awareness_document(results=results, summary=summary)
    (OUTPUT_DIR / "awareness_report.md").write_text(awareness_doc, encoding="utf-8")

    _print_console_summary(results, summary)


if __name__ == "__main__":
    main()
