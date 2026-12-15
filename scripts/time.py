#!/usr/bin/env python3
"""Prints Table 3 from Criterion's results (run `cargo bench --bench time` first).

Usage: scripts/time.py [target/criterion]

Shows the measured mean per ballot in milliseconds next to the value in the paper.
Absolute times depend on the machine; the paper's were taken on an Apple M2 Pro
(10 cores, 32 GB). Needs only the Python 3 standard library.
"""
import json
import sys
from pathlib import Path

CANDIDATES = [10, 30, 50, 100, 150]
# (generate, verify) in ms, as printed in the paper.
PAPER = {
    "P256": ([18, 33, 59, 115, 221], [7, 14, 27, 54, 108]),
    "P384": ([53, 96, 172, 325, 623], [26, 48, 89, 175, 339]),
    "FiniteField": ([73, 185, 278, 517, 769], [45, 80, 117, 204, 287]),
    "ElectionGuard": ([174, 526, 874, 1742, 2632], [291, 877, 1471, 2908, 4381]),
}


def mean_ms(root, group, op, n):
    path = root / f"time-{group}" / op / str(n) / "new" / "estimates.json"
    if not path.exists():
        return None
    return json.loads(path.read_text())["mean"]["point_estimate"] / 1e6


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "target/criterion")
    missing = False
    for i, op in enumerate(("generate", "verify")):
        title = "Record generation" if op == "generate" else "Verification"
        print(f"{title} time per ballot (ms): measured (paper)")
        print(f"{'candidates':<14}" + "".join(f"{n:>16}" for n in CANDIDATES))
        for group, paper in PAPER.items():
            cells = []
            for n, ref in zip(CANDIDATES, paper[i]):
                got = mean_ms(root, group, op, n)
                missing |= got is None
                cells.append(f"{'-' if got is None else f'{got:.0f}'} ({ref})")
            print(f"{group:<14}" + "".join(f"{c:>16}" for c in cells))
        print()
    if missing:
        sys.exit("some measurements are missing: run `cargo bench --bench time`")


if __name__ == "__main__":
    main()
