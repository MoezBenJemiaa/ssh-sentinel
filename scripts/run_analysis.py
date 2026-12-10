"""Full batch analysis: console summary + reports + exports in one command.

Usage:  python scripts/run_analysis.py [--input data/SSH_2k.log] [--ml]

Defaults to data/SSH_2k.log when present, otherwise to the clearly-labelled
synthetic sample. Equivalent to ``main.py analyze`` followed by ``main.py report``.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config import DEFAULT_DATASET, SYNTHETIC_DATASET  # noqa: E402
from main import main as cli_main  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the complete SSH Sentinel batch analysis.")
    default = DEFAULT_DATASET if DEFAULT_DATASET.is_file() else SYNTHETIC_DATASET
    parser.add_argument("--input", type=Path, default=default, help=f"log file (default: {default.name})")
    parser.add_argument("--ml", action="store_true", help="enable IsolationForest anomaly detection")
    args = parser.parse_args()
    extra = ["--ml"] if args.ml else []
    code = cli_main(["analyze", "--input", str(args.input), *extra])
    if code >= 4:
        return code
    return cli_main(["report", "--input", str(args.input), *extra])


if __name__ == "__main__":
    sys.exit(main())
