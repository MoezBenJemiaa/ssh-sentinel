"""Append synthetic sshd lines to a LOCAL file to demonstrate live monitoring.

It only copies lines from the synthetic fixture into a target file, rewriting
timestamps to "now". It does not touch any network or real SSH service.

Usage:
    python scripts/simulate_log_growth.py --target data/live_demo.log --rate 4 --count 300
"""

from __future__ import annotations

import argparse
import re
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data" / "sample_synthetic_ssh.log"
STAMP = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} ")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", type=Path, default=ROOT / "data" / "live_demo.log")
    parser.add_argument("--rate", type=float, default=4.0, help="lines per second (default: 4)")
    parser.add_argument("--count", type=int, default=300, help="lines to append (default: 300)")
    args = parser.parse_args()
    if not 0.1 <= args.rate <= 1000 or not 1 <= args.count <= 1_000_000:
        parser.error("rate must be 0.1-1000 and count 1-1000000")
    if args.target.suffix.lower() not in {".log", ".txt"}:
        parser.error("target must be a .log or .txt file")
    lines = [line for line in SOURCE.read_text(encoding="utf-8").splitlines() if STAMP.match(line)]
    if not lines:
        parser.error("synthetic fixture missing; run scripts/generate_synthetic_log.py first")
    args.target.parent.mkdir(parents=True, exist_ok=True)
    sys.stdout.write(f"Appending {args.count} lines to {args.target} at {args.rate}/s (Ctrl+C to stop)\n")
    try:
        with args.target.open("a", encoding="utf-8") as handle:
            for i in range(args.count):
                now = datetime.now()
                stamp = f"{now:%b} {now.day:>2} {now:%H:%M:%S} "
                handle.write(STAMP.sub(stamp, lines[i % len(lines)], count=1) + "\n")
                handle.flush()
                time.sleep(1.0 / args.rate)
    except KeyboardInterrupt:
        sys.stdout.write("Stopped.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
