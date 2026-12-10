"""SSH Sentinel command-line interface.

Examples::

    python main.py analyze --input data/SSH_2k.log
    python main.py analyze --input data/SSH_2k.log --threshold 5 --window 10 --users 5
    python main.py report  --input data/SSH_2k.log --format html md
    python main.py hash    --input data/SSH_2k.log
    python main.py monitor --input data/SSH_2k.log --interval 2
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from config import (
    DEFAULT_BRUTE_FORCE_THRESHOLD,
    DEFAULT_COMPROMISE_MIN_FAILURES,
    DEFAULT_ENUMERATION_THRESHOLD,
    DEFAULT_WINDOW_MINUTES,
    GENERATED_DIR,
    DetectionConfig,
    configure_logging,
)
from core.integrity import build_evidence, verify_sha256
from core.models import Alert
from core.parser import DEFAULT_LOG_YEAR
from core.validation import InputValidationError, validate_log_path

logger = logging.getLogger("ssh_sentinel")

SEVERITY_ICONS = {"CRITICAL": "[!!]", "HIGH": "[! ]", "MEDIUM": "[~ ]", "LOW": "[i ]"}


def _bounded_int(minimum: int, maximum: int):
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from exc
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(f"must be between {minimum} and {maximum}")
        return number

    return parse


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}") from exc
    if not 0.2 <= number <= 3600:
        raise argparse.ArgumentTypeError("must be between 0.2 and 3600 seconds")
    return number


def build_parser() -> argparse.ArgumentParser:
    """Create the argparse command tree."""
    parser = argparse.ArgumentParser(
        prog="ssh-sentinel",
        description="SSH Sentinel - offline SSH brute-force detection and SOC reporting.",
    )
    parser.add_argument(
        "--log-level",
        default="WARNING",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="diagnostic log verbosity (default: WARNING)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_input(p: argparse.ArgumentParser) -> None:
        p.add_argument("--input", "-i", required=True, type=Path, help="SSH log file (.log/.txt)")

    def add_detection(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--threshold",
            "-t",
            type=_bounded_int(2, 10_000),
            default=DEFAULT_BRUTE_FORCE_THRESHOLD,
            help=f"failed attempts that trigger brute-force (default: {DEFAULT_BRUTE_FORCE_THRESHOLD})",
        )
        p.add_argument(
            "--window",
            "-w",
            type=_bounded_int(1, 10_080),
            default=DEFAULT_WINDOW_MINUTES,
            help=f"sliding window in minutes (default: {DEFAULT_WINDOW_MINUTES})",
        )
        p.add_argument(
            "--users",
            "-u",
            type=_bounded_int(2, 10_000),
            default=DEFAULT_ENUMERATION_THRESHOLD,
            help=f"distinct usernames for enumeration (default: {DEFAULT_ENUMERATION_THRESHOLD})",
        )
        p.add_argument(
            "--compromise-failures",
            type=_bounded_int(1, 10_000),
            default=DEFAULT_COMPROMISE_MIN_FAILURES,
            help=f"failures before a success that indicate compromise (default: {DEFAULT_COMPROMISE_MIN_FAILURES})",
        )
        p.add_argument(
            "--year",
            "-y",
            type=_bounded_int(1970, 2100),
            default=DEFAULT_LOG_YEAR,
            help=f"year assumed for syslog timestamps (default: {DEFAULT_LOG_YEAR})",
        )
        p.add_argument("--ml", action="store_true", help="enable optional IsolationForest anomaly detection")

    analyze = sub.add_parser("analyze", help="parse a log and print detection results")
    add_input(analyze)
    add_detection(analyze)
    analyze.add_argument("--json-out", type=Path, help="also export alerts to this JSON file")
    analyze.add_argument("--limit", type=_bounded_int(1, 10_000), default=20, help="alerts to print (default: 20)")

    report = sub.add_parser("report", help="generate Markdown/HTML reports, charts and exports")
    add_input(report)
    add_detection(report)
    report.add_argument("--format", "-f", nargs="+", choices=["md", "html"], default=["md", "html"])
    report.add_argument(
        "--output-dir", "-o", type=Path, default=GENERATED_DIR, help="report directory (default: reports/generated)"
    )

    hash_cmd = sub.add_parser("hash", help="compute (and optionally verify) the SHA-256 of a log file")
    add_input(hash_cmd)
    hash_cmd.add_argument("--verify", metavar="SHA256", help="expected digest to compare against")

    monitor = sub.add_parser("monitor", help="follow a growing log file and alert in near real time")
    add_input(monitor)
    add_detection(monitor)
    monitor.add_argument("--interval", type=_positive_float, default=2.0, help="poll interval seconds (default: 2)")
    monitor.add_argument("--from-start", action="store_true", help="process existing content first")
    monitor.add_argument(
        "--max-iterations",
        type=_bounded_int(1, 10_000_000),
        default=None,
        help="stop after N polls (default: run until Ctrl+C)",
    )
    return parser


def _config_from_args(args: argparse.Namespace) -> DetectionConfig:
    return DetectionConfig(
        brute_force_threshold=args.threshold,
        window_minutes=args.window,
        enumeration_threshold=args.users,
        compromise_min_failures=args.compromise_failures,
        log_year=args.year,
        enable_ml=bool(args.ml),
    )


def _print_alert(alert: Alert, out: TextIO) -> None:
    icon = SEVERITY_ICONS.get(alert.severity.value, "")
    out.write(
        f"{icon} {alert.severity.value:<8} {alert.alert_id}  {alert.rule.label:<28} {alert.source_ip:<16} "
        f"events={alert.event_count:<5} {alert.start_time:%Y-%m-%d %H:%M:%S} -> {alert.end_time:%H:%M:%S}\n"
        f"      {alert.description}\n"
    )


def cmd_analyze(args: argparse.Namespace, out: TextIO | None = None) -> int:
    """Run the full analysis and print a console summary."""
    out = out or sys.stdout
    from core.pipeline import analyze_file
    from reports.exporters import alerts_to_json, write_text

    result = analyze_file(args.input, _config_from_args(args))
    s, p = result.summary, result.parse_stats
    out.write("\nSSH SENTINEL - analysis summary\n" + "=" * 64 + "\n")
    out.write(f"File            : {result.evidence.file_name} ({result.evidence.size_human})\n")
    out.write(f"SHA-256         : {result.evidence.sha256}\n")
    out.write(
        f"Lines           : {p.total_lines} total, {p.recognized_lines} recognised, "
        f"{p.ignored_lines} ignored, {p.parse_errors} errors\n"
    )
    out.write(f"Period          : {s.first_event} -> {s.last_event}\n")
    out.write(
        f"Auth attempts   : {s.auth_attempts} ({s.failed_attempts} failed, {s.successful_logins} successful, "
        f"{s.failure_rate_pct:.1f}% failure rate)\n"
    )
    out.write(
        f"Invalid users   : {s.invalid_user_attempts} attempts "
        f"({s.invalid_user_failure_pct:.1f}% of failures target non-existent users)\n"
    )
    out.write(f"Source IPs      : {s.unique_source_ips} unique, {s.suspicious_ips} suspicious\n")
    sev = ", ".join(f"{k}={v}" for k, v in s.alerts_by_severity.items())
    out.write(f"Alerts          : {s.total_alerts} ({sev})\n")
    out.write(f"Security status : {s.security_status}\n" + "-" * 64 + "\n")
    for alert in result.alerts[: args.limit]:
        _print_alert(alert, out)
    if len(result.alerts) > args.limit:
        out.write(f"... {len(result.alerts) - args.limit} more alert(s); use --limit or --json-out\n")
    if result.config.enable_ml:
        out.write(f"\nML anomalies ({result.ml_status}): {len(result.ml_alerts)} - not confirmed attacks\n")
        for key, ips in result.ml_comparison.items():
            out.write(f"  {key:<11}: {', '.join(ips) or '-'}\n")
    if args.json_out:
        meta = {"evidence": result.evidence.to_dict(), "summary": s.to_dict()}
        write_text(args.json_out, alerts_to_json(result.alerts, meta, result.ml_alerts))
        out.write(f"\nAlerts exported to {args.json_out}\n")
    return 2 if s.critical_alerts else (1 if s.total_alerts else 0)


def cmd_report(args: argparse.Namespace, out: TextIO | None = None) -> int:
    """Generate reports, charts and JSON/CSV exports."""
    out = out or sys.stdout
    from core.pipeline import analyze_file
    from reports.exporters import alerts_to_json, statistics_to_csv, write_text
    from reports.report import save_report

    result = analyze_file(args.input, _config_from_args(args))
    artifacts = save_report(result, args.output_dir, formats=args.format)
    stamp = result.completed_at.strftime("%Y%m%d_%H%M%S")
    meta = {"evidence": result.evidence.to_dict(), "summary": result.summary.to_dict()}
    alerts_path = write_text(
        args.output_dir / f"alerts_{stamp}.json", alerts_to_json(result.alerts, meta, result.ml_alerts)
    )
    stats_path = write_text(
        args.output_dir / f"statistics_{stamp}.csv",
        statistics_to_csv({"summary": result.summary.to_dict(), "parsing": result.parse_stats.to_dict()}),
    )
    out.write("Report generated:\n")
    for label, path in (
        ("Markdown", artifacts.markdown),
        ("HTML", artifacts.html),
        ("Alerts JSON", alerts_path),
        ("Statistics CSV", stats_path),
    ):
        if path:
            out.write(f"  {label:<15} {path}\n")
    out.write(f"  {'Charts':<15} {len(artifacts.charts)} PNG file(s) in reports/charts\n")
    out.write(f"  {'SHA-256':<15} {result.evidence.sha256}\n")
    return 0


def cmd_hash(args: argparse.Namespace, out: TextIO | None = None) -> int:
    """Print evidence metadata and optionally verify a digest."""
    out = out or sys.stdout
    path = validate_log_path(args.input)
    evidence = build_evidence(path)
    out.write(json.dumps(evidence.to_dict(), indent=2) + "\n")
    if args.verify:
        ok = verify_sha256(path, args.verify)
        out.write(f"Integrity check: {'MATCH' if ok else 'MISMATCH'}\n")
        return 0 if ok else 3
    return 0


def cmd_monitor(args: argparse.Namespace, out: TextIO | None = None) -> int:
    """Follow a log file and print new alerts as they appear."""
    out = out or sys.stdout
    from monitoring.file_monitor import MonitorSession

    path = validate_log_path(args.input)
    session = MonitorSession(path, _config_from_args(args), from_start=args.from_start)
    out.write(f"Monitoring {path.name} every {args.interval}s (Ctrl+C to stop). No automatic blocking.\n")
    out.flush()
    iterations = 0
    try:
        while args.max_iterations is None or iterations < args.max_iterations:
            update = session.update()
            iterations += 1
            if update.new_entries:
                out.write(
                    f"[{time.strftime('%H:%M:%S')}] +{update.new_lines} line(s), "
                    f"{update.total_entries} event(s) tracked\n"
                )
            for alert in sorted(update.new_alerts, key=lambda a: a.sort_key):
                _print_alert(alert, out)
            out.flush()
            if args.max_iterations is None or iterations < args.max_iterations:
                time.sleep(args.interval)
    except KeyboardInterrupt:
        out.write("\nMonitoring stopped.\n")
    return 0


COMMANDS = {"analyze": cmd_analyze, "report": cmd_report, "hash": cmd_hash, "monitor": cmd_monitor}


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Exit codes: 0 ok / no alerts, 1 alerts, 2 critical alerts,
    3 hash mismatch, 4 invalid input, 5 unexpected error."""
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    try:
        return COMMANDS[args.command](args)
    except (InputValidationError, ValueError) as exc:
        logger.error("%s", exc)
        sys.stderr.write(f"error: {exc}\n")
        return 4
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        sys.stderr.write(f"error: {exc.strerror or exc}\n")
        return 5


if __name__ == "__main__":
    sys.exit(main())
