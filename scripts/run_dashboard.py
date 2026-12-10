"""Launch the Streamlit dashboard from any working directory.

Usage:  python scripts/run_dashboard.py [--port 8501]

Streamlit is started in-process through its public CLI entry point (no
subprocess, no shell).
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description="Launch the SSH Sentinel dashboard.")
    parser.add_argument("--port", type=int, default=8501, help="HTTP port (default: 8501)")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1, local only)")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")

    from streamlit.web import cli as stcli

    os.chdir(ROOT)
    sys.argv = [
        "streamlit",
        "run",
        str(ROOT / "app.py"),
        "--server.port",
        str(args.port),
        "--server.address",
        args.host,
    ]
    return stcli.main()


if __name__ == "__main__":
    sys.exit(main())
