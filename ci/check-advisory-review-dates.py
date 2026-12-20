#!/usr/bin/env python3
"""Require a current review date for each configured dependency advisory ignore."""

from datetime import date, datetime, timezone
from pathlib import Path
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def review_errors(root: Path, today: date) -> list[str]:
    review_path = root / "ci/advisory-review-dates.toml"
    dates = tomllib.loads(review_path.read_text())
    advisories = set()
    for config in ("deny.toml", ".cargo/audit.toml"):
        ignores = tomllib.loads((root / config).read_text())["advisories"]["ignore"]
        advisories.update(ignore["id"] if isinstance(ignore, dict) else ignore for ignore in ignores)

    errors = []
    for advisory in sorted(advisories):
        deadline = dates.get(advisory)
        if type(deadline) is not date:
            errors.append(f"{advisory}: missing or invalid review date in {review_path.name}")
        elif deadline < today:
            errors.append(f"{advisory}: review date {deadline} has passed")
    return errors


if __name__ == "__main__":
    errors = review_errors(ROOT, datetime.now(timezone.utc).date())
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print("Advisory review dates are current")
