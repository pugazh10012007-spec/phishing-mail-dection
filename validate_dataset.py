from __future__ import annotations

import argparse
from pathlib import Path

from src.data_validation import SampleValidationError, load_and_validate_samples


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate email sample dataset against runtime schema rules."
    )
    parser.add_argument(
        "--file",
        default="data/email_samples.json",
        help="Path to dataset JSON file.",
    )
    args = parser.parse_args()

    target = Path(args.file).resolve()
    try:
        samples = load_and_validate_samples(target)
    except SampleValidationError as error:
        print(f"Validation failed: {error}")
        return 1

    print(f"Validation passed: {len(samples)} sample(s) in {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
