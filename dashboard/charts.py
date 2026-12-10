"""Interactive Plotly figures for the dashboard (dark SOC theme).

Colours: failed = red, successful = aqua, single series = blue (validated
for colour-vision deficiency on the dark surface); severities use the
reserved status colours from :class:`core.enums.Severity`. Multi-series
charts always carry a legend and hover tooltips.
"""

from __future__ import annotations

from collections.abc import Sequence

import pandas as pd
import plotly.graph_objects as go

from analysis import statistics as stats
from core.enums import Severity
from core.models import Alert

SURFACE = "rgba(0,0,0,0)"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
GRID = "#1e293b"
FAILED = "#eb6263"
SUCCESS = "#00a888"
SERIES = "#338ced"
SECOND = "#e76624"
SEQUENTIAL = [[0.0, "#0f1626"], [0.15, "#0e3d7e"], [0.4, "#2370cd"], [0.7, "#519ced"], [1.0, "#cce3fd"]]
EVENT_COLORS = {"Failed": FAILED, "Successful": SUCCESS, "Invalid user": SECOND, "Other": "#64748b"}


def _layout(fig: go.Figure, height: int = 320, legend: bool = True) -> go.Figure:
    fig.update_layout(
        height=height,
        margin={"l": 8, "r": 8, "t": 10, "b": 8},
        paper_bgcolor=SURFACE,
        plot_bgcolor=SURFACE,
        font={"family": "Inter, Segoe UI, system-ui, sans-serif", "color": MUTED, "size": 12},
        hoverlabel={"bgcolor": "#0f1626", "bordercolor": "#2a3a55", "font": {"color": TEXT}},
        showlegend=legend,
        legend={
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "xanchor": "right",
            "x": 1,
            "font": {"color": TEXT},
            "bgcolor": "rgba(0,0,0,0)",
        },
        bargap=0.25,
    )
    fig.update_xaxes(gridcolor=GRID, zeroline=False, linecolor=GRID, tickfont={"color": MUTED})
    fig.update_yaxes(gridcolor=GRID, zeroline=False, linecolor=GRID, tickfont={"color": MUTED})
    return fig


def empty_figure(message: str = "No data for this view", height: int = 300) -> go.Figure:
    """Placeholder figure."""
    fig = go.Figure()
    fig.add_annotation(text=message, showarrow=False, font={"color": MUTED, "size": 13})
    fig.update_xaxes(visible=False)
    fig.update_yaxes(visible=False)
    return _layout(fig, height, legend=False)


def activity_over_time(df: pd.DataFrame, height: int = 320) -> go.Figure:
    """Failed vs successful attempts over time (area + line)."""
    series = stats.activity_over_time(df)
    if series.empty:
        return empty_figure(height=height)
    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=series["timestamp"],
            y=series["failed"],
            name="Failed",
            mode="lines",
            line={"color": FAILED, "width": 2},
            fill="tozeroy",
            fillcolor="rgba(235,98,99,0.12)",
        )
    )
    fig.add_trace(
        go.Scatter(
            x=series["timestamp"],
            y=series["successful"],
            name="Successful",
            mode="lines",
            line={"color": SUCCESS, "width": 2},
        )
    )
    fig.update_layout(hovermode="x unified")
    fig.update_yaxes(title_text="Attempts per interval", title_font={"size": 11})
    return _layout(fig, height)


def outcome_donut(df: pd.DataFrame, height: int = 300) -> go.Figure:
    """Failed vs successful authentication donut."""
    failed = int(df["is_failure"].sum()) if not df.empty else 0
    success = int(df["is_success"].sum()) if not df.empty else 0
    if failed + success == 0:
        return empty_figure(height=height)
    fig = go.Figure(
        go.Pie(
            labels=["Failed", "Successful"],
            values=[failed, success],
            hole=0.62,
            sort=False,
            marker={"colors": [FAILED, SUCCESS], "line": {"color": "#070b14", "width": 2}},
            textinfo="label+percent",
            textfont={"color": TEXT},
            hovertemplate="%{label}: %{value}<extra></extra>",
        )
    )
    fig.add_annotation(
        text=f"<b>{failed + success}</b><br><span style='font-size:11px'>attempts</span>",
        showarrow=False,
        font={"color": TEXT, "size": 18},
    )
    return _layout(fig, height)


def severity_distribution(alerts: Sequence[Alert], height: int = 300) -> go.Figure:
    """Alerts per severity."""
    if not alerts:
        return empty_figure("No alerts", height)
    levels = list(Severity)
    counts = [sum(1 for a in alerts if a.severity is s) for s in levels]
    fig = go.Figure(
        go.Bar(
            x=[s.value for s in levels],
            y=counts,
            marker={"color": [s.color for s in levels], "cornerradius": 4},
            text=counts,
            textposition="outside",
            textfont={"color": TEXT},
            hovertemplate="%{x}: %{y} alert(s)<extra></extra>",
        )
    )
    fig.update_yaxes(rangemode="tozero")
    return _layout(fig, height, legend=False)


def horizontal_bars(
    labels: Sequence[str], values: Sequence[int], name: str, height: int = 340, color: str = SERIES
) -> go.Figure:
    """Ranked horizontal bar chart (largest on top)."""
    if not labels:
        return empty_figure(height=height)
    fig = go.Figure(
        go.Bar(
            x=list(values)[::-1],
            y=list(labels)[::-1],
            orientation="h",
            name=name,
            marker={"color": color, "cornerradius": 4},
            text=list(values)[::-1],
            textposition="outside",
            textfont={"color": TEXT},
            hovertemplate="%{y}: %{x} " + name.lower() + "<extra></extra>",
        )
    )
    fig.update_yaxes(gridcolor="rgba(0,0,0,0)", tickfont={"family": "Consolas, monospace", "color": TEXT})
    return _layout(fig, height, legend=False)


def top_ips(df: pd.DataFrame, n: int = 10, height: int = 340) -> go.Figure:
    """Top attacking IPs by failed attempts."""
    top = stats.top_failed_ips(df, n)
    return horizontal_bars(
        top["source_ip"].tolist(), top["failed_attempts"].astype(int).tolist(), "Failed attempts", height
    )


def top_usernames(df: pd.DataFrame, n: int = 10, height: int = 340) -> go.Figure:
    """Most targeted usernames."""
    top = stats.top_usernames(df, n)
    return horizontal_bars(
        top["username"].astype(str).tolist(), top["attempts"].astype(int).tolist(), "Attempts", height
    )


def hourly(df: pd.DataFrame, height: int = 320) -> go.Figure:
    """Stacked hourly distribution."""
    data = stats.hourly_distribution(df)
    if data[["failed", "successful"]].to_numpy().sum() == 0:
        return empty_figure(height=height)
    fig = go.Figure()
    fig.add_trace(go.Bar(x=data["hour"], y=data["failed"], name="Failed", marker={"color": FAILED}))
    fig.add_trace(go.Bar(x=data["hour"], y=data["successful"], name="Successful", marker={"color": SUCCESS}))
    fig.update_layout(barmode="stack", hovermode="x unified")
    fig.update_xaxes(title_text="Hour of day", dtick=2, title_font={"size": 11})
    return _layout(fig, height)


def invalid_vs_valid(df: pd.DataFrame, height: int = 300) -> go.Figure:
    """Failed attempts against existing vs non-existent usernames."""
    split = stats.invalid_vs_valid(df)
    if sum(split.values()) == 0:
        return empty_figure(height=height)
    fig = go.Figure(
        go.Pie(
            labels=list(split),
            values=list(split.values()),
            hole=0.62,
            sort=False,
            marker={"colors": [SERIES, SECOND], "line": {"color": "#070b14", "width": 2}},
            textinfo="label+percent",
            textfont={"color": TEXT},
            hovertemplate="%{label}: %{value}<extra></extra>",
        )
    )
    return _layout(fig, height)


def heatmap(df: pd.DataFrame, height: int = 320) -> go.Figure:
    """Day-of-week x hour activity heatmap."""
    grid = stats.activity_heatmap(df)
    if grid.to_numpy().sum() == 0:
        return empty_figure(height=height)
    fig = go.Figure(
        go.Heatmap(
            z=grid.to_numpy(),
            x=list(grid.columns),
            y=[d[:3] for d in grid.index],
            colorscale=SEQUENTIAL,
            xgap=2,
            ygap=2,
            hovertemplate="%{y} %{x}:00 - %{z} attempts<extra></extra>",
            colorbar={"tickfont": {"color": MUTED}, "outlinewidth": 0, "thickness": 10},
        )
    )
    fig.update_xaxes(dtick=2, title_text="Hour of day", title_font={"size": 11}, gridcolor="rgba(0,0,0,0)")
    fig.update_yaxes(autorange="reversed", gridcolor="rgba(0,0,0,0)")
    return _layout(fig, height, legend=False)


def event_types(df: pd.DataFrame, height: int = 340) -> go.Figure:
    """Event volume per event type."""
    counts = stats.event_type_counts(df)
    return horizontal_bars(counts["event_label"].tolist(), counts["count"].astype(int).tolist(), "Events", height)


def ip_timeline(events: pd.DataFrame, height: int = 300) -> go.Figure:
    """Per-IP authentication timeline as a categorical strip plot."""
    if events.empty:
        return empty_figure(height=height)
    frame = events.copy()
    frame["outcome"] = "Other"
    frame.loc[frame["event_type"] == "invalid_user", "outcome"] = "Invalid user"
    frame.loc[frame["is_failure"], "outcome"] = "Failed"
    frame.loc[frame["is_success"], "outcome"] = "Successful"
    fig = go.Figure()
    for outcome in ["Failed", "Invalid user", "Successful", "Other"]:
        subset = frame[frame["outcome"] == outcome]
        if subset.empty:
            continue
        fig.add_trace(
            go.Scatter(
                x=subset["timestamp"],
                y=[outcome] * len(subset),
                mode="markers",
                name=outcome,
                marker={"color": EVENT_COLORS[outcome], "size": 9, "line": {"color": "#070b14", "width": 1.5}},
                customdata=subset[["username", "event_label"]].fillna("-").to_numpy(),
                hovertemplate="%{x|%Y-%m-%d %H:%M:%S}<br>%{customdata[1]}<br>user: %{customdata[0]}<extra></extra>",
            )
        )
    fig.update_yaxes(categoryorder="array", categoryarray=["Other", "Successful", "Invalid user", "Failed"])
    return _layout(fig, height)


def ip_activity_bars(events: pd.DataFrame, height: int = 280) -> go.Figure:
    """Per-minute attempt counts for one IP."""
    attempts = events[events["is_failure"] | events["is_success"]]
    if attempts.empty:
        return empty_figure(height=height)
    per_min = attempts.set_index("timestamp").resample("1min").agg({"is_failure": "sum", "is_success": "sum"})
    per_min = per_min[(per_min["is_failure"] > 0) | (per_min["is_success"] > 0)].reset_index()
    fig = go.Figure()
    fig.add_trace(go.Bar(x=per_min["timestamp"], y=per_min["is_failure"], name="Failed", marker={"color": FAILED}))
    fig.add_trace(go.Bar(x=per_min["timestamp"], y=per_min["is_success"], name="Successful", marker={"color": SUCCESS}))
    fig.update_layout(barmode="stack", hovermode="x unified")
    fig.update_yaxes(title_text="Attempts / minute", title_font={"size": 11})
    return _layout(fig, height)
