"""Static matplotlib charts for reports (PNG files saved in ``reports/charts``).

Palette: dark surface, categorical slots validated for colour-vision
deficiency (failed = red, successful = aqua, single series = blue); severity
colours come from :class:`core.enums.Severity`. Every multi-series chart has a
legend, so identity is never conveyed by colour alone.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless backend: no display required

import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import pandas as pd

from analysis import statistics as stats
from core.enums import Severity
from core.models import Alert

logger = logging.getLogger(__name__)

SURFACE = "#0f1626"
PAGE = "#0b1120"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
GRID = "#1e293b"
FAILED = "#eb6263"
SUCCESS = "#00a888"
SERIES = "#338ced"
SEQUENTIAL = ["#0f1626", "#0e3d7e", "#1757ac", "#2370cd", "#338ced", "#6aabf1", "#b6d5f8"]

CHART_FILES = {
    "activity": "auth_activity_over_time.png",
    "hourly": "hourly_distribution.png",
    "top_ips": "top_attacking_ips.png",
    "usernames": "top_targeted_usernames.png",
    "outcome": "success_vs_failure.png",
    "severity": "alert_severity_distribution.png",
    "heatmap": "activity_heatmap.png",
}


def _style(ax: plt.Axes, title: str, xlabel: str = "", ylabel: str = "") -> None:
    ax.set_facecolor(SURFACE)
    ax.set_title(title, color=TEXT, fontsize=12, fontweight="bold", loc="left", pad=12)
    ax.set_xlabel(xlabel, color=MUTED, fontsize=9)
    ax.set_ylabel(ylabel, color=MUTED, fontsize=9)
    ax.tick_params(colors=MUTED, labelsize=8, length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def _figure(width: float = 9.0, height: float = 4.2) -> tuple[plt.Figure, plt.Axes]:
    fig, ax = plt.subplots(figsize=(width, height), dpi=130)
    fig.patch.set_facecolor(PAGE)
    return fig, ax


def _no_data(ax: plt.Axes, title: str) -> None:
    _style(ax, title)
    ax.grid(False)
    ax.set_xticks([])
    ax.set_yticks([])
    ax.text(0.5, 0.5, "No data for this view", ha="center", va="center", color=MUTED, transform=ax.transAxes)


def _legend(ax: plt.Axes) -> None:
    legend = ax.legend(frameon=False, fontsize=8, loc="lower right", bbox_to_anchor=(1.0, 1.0), ncol=2)
    for text in legend.get_texts():
        text.set_color(TEXT)


def _save(fig: plt.Figure, path: Path) -> Path:
    fig.tight_layout()
    fig.savefig(path, facecolor=fig.get_facecolor())
    plt.close(fig)
    return path


def plot_activity(df: pd.DataFrame, path: Path) -> Path:
    """Failed vs successful attempts over time."""
    fig, ax = _figure()
    series = stats.activity_over_time(df)
    title = "Authentication activity over time"
    if series.empty:
        _no_data(ax, title)
    else:
        ax.plot(series["timestamp"], series["failed"], color=FAILED, linewidth=2, label="Failed")
        ax.fill_between(series["timestamp"], series["failed"], color=FAILED, alpha=0.15)
        ax.plot(series["timestamp"], series["successful"], color=SUCCESS, linewidth=2, label="Successful")
        _style(ax, title, ylabel="Attempts per interval")
        _legend(ax)
        locator = mdates.AutoDateLocator()
        ax.xaxis.set_major_locator(locator)
        ax.xaxis.set_major_formatter(mdates.ConciseDateFormatter(locator))
    return _save(fig, path)


def plot_hourly(df: pd.DataFrame, path: Path) -> Path:
    """Stacked attempts per hour of day."""
    fig, ax = _figure()
    hourly = stats.hourly_distribution(df)
    title = "Hourly distribution of authentication attempts"
    if hourly[["failed", "successful"]].to_numpy().sum() == 0:
        _no_data(ax, title)
    else:
        ax.bar(hourly["hour"], hourly["failed"], color=FAILED, label="Failed", width=0.8)
        ax.bar(
            hourly["hour"],
            hourly["successful"],
            bottom=hourly["failed"],
            color=SUCCESS,
            label="Successful",
            width=0.8,
            edgecolor=SURFACE,
            linewidth=1,
        )
        ax.set_xticks(range(0, 24, 2))
        _style(ax, title, xlabel="Hour of day", ylabel="Attempts")
        _legend(ax)
    return _save(fig, path)


def _barh(labels: Sequence[str], values: Sequence[int], title: str, path: Path, xlabel: str) -> Path:
    fig, ax = _figure(9.0, 4.6)
    if not labels:
        _no_data(ax, title)
        return _save(fig, path)
    ax.barh(list(labels)[::-1], list(values)[::-1], color=SERIES, height=0.6)
    _style(ax, title, xlabel=xlabel)
    ax.grid(axis="y", visible=False)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    for y, v in enumerate(list(values)[::-1]):
        ax.text(v, y, f" {v}", va="center", color=TEXT, fontsize=8)
    return _save(fig, path)


def plot_top_ips(df: pd.DataFrame, path: Path) -> Path:
    """Top 10 IPs by failed attempts."""
    top = stats.top_failed_ips(df, 10)
    return _barh(
        top["source_ip"].tolist(),
        top["failed_attempts"].astype(int).tolist(),
        "Top 10 attacking IP addresses (failed attempts)",
        path,
        "Failed attempts",
    )


def plot_usernames(df: pd.DataFrame, path: Path) -> Path:
    """Most targeted usernames."""
    top = stats.top_usernames(df, 10)
    return _barh(
        top["username"].astype(str).tolist(),
        top["attempts"].astype(int).tolist(),
        "Most targeted usernames",
        path,
        "Attempts",
    )


def plot_outcome(df: pd.DataFrame, path: Path) -> Path:
    """Donut chart of failed vs successful authentication."""
    fig, ax = _figure(6.0, 4.2)
    failed = int(df["is_failure"].sum()) if not df.empty else 0
    success = int(df["is_success"].sum()) if not df.empty else 0
    title = "Failed vs successful authentication"
    if failed + success == 0:
        _no_data(ax, title)
        return _save(fig, path)
    wedges, _ = ax.pie(
        [failed, success],
        colors=[FAILED, SUCCESS],
        startangle=90,
        counterclock=False,
        wedgeprops={"width": 0.35, "edgecolor": PAGE, "linewidth": 2},
    )
    ax.text(
        0,
        0,
        f"{100 * failed / (failed + success):.1f}%\nfailed",
        ha="center",
        va="center",
        color=TEXT,
        fontsize=13,
        fontweight="bold",
    )
    legend = ax.legend(
        wedges,
        [f"Failed ({failed})", f"Successful ({success})"],
        frameon=False,
        loc="center left",
        bbox_to_anchor=(1.0, 0.5),
        fontsize=9,
    )
    for text in legend.get_texts():
        text.set_color(TEXT)
    ax.set_title(title, color=TEXT, fontsize=12, fontweight="bold", loc="left")
    return _save(fig, path)


def plot_severity(alerts: Sequence[Alert], path: Path) -> Path:
    """Alert count per severity, in severity colours."""
    fig, ax = _figure(7.0, 4.0)
    levels = list(Severity)
    counts = [sum(1 for a in alerts if a.severity is level) for level in levels]
    title = "Alert severity distribution"
    if not alerts:
        _no_data(ax, title)
        return _save(fig, path)
    ax.bar([s.value for s in levels], counts, color=[s.color for s in levels], width=0.6)
    for x, value in enumerate(counts):
        ax.text(x, value, f"{value}", ha="center", va="bottom", color=TEXT, fontsize=9)
    _style(ax, title, ylabel="Alerts")
    return _save(fig, path)


def plot_heatmap(df: pd.DataFrame, path: Path) -> Path:
    """Attempts by weekday and hour."""
    from matplotlib.colors import LinearSegmentedColormap

    fig, ax = _figure(10.0, 4.0)
    grid = stats.activity_heatmap(df)
    title = "Activity heatmap (day of week x hour)"
    if grid.to_numpy().sum() == 0:
        _no_data(ax, title)
        return _save(fig, path)
    cmap = LinearSegmentedColormap.from_list("sentinel_blue", SEQUENTIAL)
    image = ax.imshow(grid.to_numpy(), aspect="auto", cmap=cmap)
    ax.set_yticks(range(7), [d[:3] for d in grid.index])
    ax.set_xticks(range(0, 24, 2))
    _style(ax, title, xlabel="Hour of day")
    ax.grid(False)
    cbar = fig.colorbar(image, ax=ax, fraction=0.025)
    cbar.ax.tick_params(colors=MUTED, labelsize=8)
    cbar.outline.set_visible(False)
    return _save(fig, path)


def generate_report_charts(df: pd.DataFrame, alerts: Sequence[Alert], out_dir: Path) -> dict[str, Path]:
    """Render every report chart into ``out_dir``. Failures are logged, never raised."""
    out_dir.mkdir(parents=True, exist_ok=True)
    jobs = {
        "activity": lambda p: plot_activity(df, p),
        "hourly": lambda p: plot_hourly(df, p),
        "top_ips": lambda p: plot_top_ips(df, p),
        "usernames": lambda p: plot_usernames(df, p),
        "outcome": lambda p: plot_outcome(df, p),
        "severity": lambda p: plot_severity(alerts, p),
        "heatmap": lambda p: plot_heatmap(df, p),
    }
    produced: dict[str, Path] = {}
    for key, job in jobs.items():
        try:
            produced[key] = job(out_dir / CHART_FILES[key])
        except Exception:  # a broken chart must not break the report
            logger.exception("Could not render chart %s", key)
            plt.close("all")
    logger.info("Rendered %d chart(s) into %s", len(produced), out_dir.name)
    return produced
