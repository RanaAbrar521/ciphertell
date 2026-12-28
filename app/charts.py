"""Charts for the dashboard."""

from __future__ import annotations

from dataclasses import dataclass

import altair as alt
import pandas as pd

from ciphertell.tables import NORMAL_LABEL, RANDOM_LABEL

CRITICAL = "#dc3c3d"
ALARM_LINE = 100
SCORE_TOP = 110


@dataclass(frozen=True, slots=True)
class Look:
    """Colours that depend on the light or dark theme."""

    blue: str
    orange: str
    red: str
    surface: str
    ink: str
    muted: str
    grid: str


LIGHT = Look("#257de0", "#f47230", "#ec4647", "#ffffff", "#191919", "#666666", "#e7e7e7")
DARK = Look("#338ced", "#e76624", "#eb6263", "#0e1117", "#efefef", "#9c9c9c", "#303030")


def _axis(look: Look, **options: object) -> alt.Axis:
    return alt.Axis(
        gridColor=look.grid,
        domainColor=look.grid,
        tickColor=look.grid,
        labelColor=look.muted,
        titleColor=look.muted,
        titleFontWeight="normal",
        **options,
    )


def _time(look: Look) -> alt.X:
    axis = _axis(look, format="%H:%M:%S", grid=False, labelOverlap=True)
    return alt.X("Time (UTC):T", scale=alt.Scale(type="utc"), title="Time (UTC)", axis=axis)


def damage_over_time(events: pd.DataFrame, look: Look) -> alt.Chart:
    """Show how the number of damaged files grows."""
    return (
        alt.Chart(events)
        .mark_area(
            color=look.orange,
            fillOpacity=0.15,
            interpolate="step-after",
            line={"color": look.orange, "strokeWidth": 2},
        )
        .encode(
            x=_time(look),
            y=alt.Y(
                "Damaged files:Q",
                title="Damaged files",
                axis=_axis(look, tickCount=4, tickMinStep=1),
            ),
            tooltip=[
                alt.Tooltip("Time (UTC):T", format="%H:%M:%S", formatType="utc"),
                "Damaged files:Q",
            ],
        )
        .properties(height=180, width="container")
    )


def score_over_time(events: pd.DataFrame, look: Look) -> alt.LayerChart:
    """Show the score of the case, with the alarm line and the damaged files."""
    time = _time(look)
    score = alt.Y(
        "Score:Q",
        title="Score (% of the alarm line)",
        scale=alt.Scale(domain=[0, SCORE_TOP]),
        axis=_axis(look, values=[0, 25, 50, 75, 100]),
    )
    line = (
        alt.Chart(events)
        .mark_line(color=look.blue, strokeWidth=2, interpolate="step-after")
        .encode(x=time, y=score)
    )
    dots = (
        alt.Chart(events)
        .mark_circle(size=80, stroke=look.surface, strokeWidth=2, opacity=1)
        .encode(
            x=time,
            y=score,
            color=alt.Color(
                "Kind:N",
                title=None,
                scale=alt.Scale(
                    domain=["Damaged file", "Normal change"], range=[look.orange, look.blue]
                ),
                legend=alt.Legend(orient="top", labelColor=look.muted),
            ),
            tooltip=[
                alt.Tooltip("Time (UTC):T", format="%H:%M:%S", formatType="utc"),
                "File:N",
                "Change:N",
                alt.Tooltip("Score:Q", format=".0f"),
                "Reason:N",
            ],
        )
        .transform_calculate(Kind="datum.Damaged ? 'Damaged file' : 'Normal change'")
    )
    return alt.layer(line, _alarm_rule(look), dots).properties(height=260, width="container")


def _alarm_rule(look: Look) -> alt.LayerChart:
    data = pd.DataFrame({"y": [ALARM_LINE], "text": ["Alarm line"]})
    rule = alt.Chart(data).mark_rule(color=CRITICAL, strokeDash=[5, 4]).encode(y="y:Q")
    text = (
        alt.Chart(data)
        .mark_text(align="left", baseline="bottom", dy=-3, dx=4, color=look.ink)
        .encode(y="y:Q", x=alt.value(0), text="text:N")
    )
    return alt.layer(rule, text)


def block_map(blocks: pd.DataFrame, look: Look) -> alt.Chart:
    """Show the entropy along a file. Colour tells which parts look random."""
    return (
        alt.Chart(blocks.assign(zero=0))
        .mark_rect(stroke=look.surface, strokeWidth=0.5)
        .encode(
            x=alt.X("From (KB):Q", title="Position in the file (KB)", axis=_axis(look, grid=False)),
            x2="To (KB):Q",
            y2="zero:Q",
            y=alt.Y(
                "Entropy:Q",
                title="Entropy (bits per byte)",
                scale=alt.Scale(domain=[0, 8]),
                axis=_axis(look, tickCount=4),
            ),
            color=alt.Color(
                "Part:N",
                title=None,
                scale=alt.Scale(
                    domain=[NORMAL_LABEL, RANDOM_LABEL], range=[look.blue, look.orange]
                ),
                legend=alt.Legend(orient="top", labelColor=look.muted),
            ),
            tooltip=["From (KB):Q", "To (KB):Q", "Entropy:Q", "Part:N"],
        )
        .properties(height=230, width="container")
    )


def reasons(table: pd.DataFrame, look: Look) -> alt.Chart:
    """Show how each measurement pushed the model."""
    return (
        alt.Chart(table)
        .mark_bar(size=16, cornerRadiusEnd=4)
        .encode(
            x=alt.X("Push:Q", title="Push: healthy (left), damaged (right)", axis=_axis(look)),
            y=alt.Y(
                "Measurement:N",
                sort=None,
                title=None,
                axis=alt.Axis(
                    labelColor=look.ink, labelLimit=340, domain=False, ticks=False, labelPadding=8
                ),
            ),
            color=alt.Color(
                "Direction:N",
                title=None,
                scale=alt.Scale(domain=["healthy", "damaged"], range=[look.blue, look.red]),
                legend=alt.Legend(orient="top", labelColor=look.muted),
            ),
            tooltip=["Measurement:N", "Push:Q", "Direction:N"],
        )
        .properties(height=alt.Step(34), width="container")
    )


def files_lost(table: pd.DataFrame, total: int, look: Look) -> alt.LayerChart:
    """Compare how many files were lost before the alarm."""
    base = alt.Chart(table).encode(
        x=alt.X(
            "Files lost:Q",
            title=f"Files damaged before the alarm (of {total})",
            scale=alt.Scale(domain=[0, total * 1.25]),
            axis=_axis(look, tickCount=5),
        ),
        y=alt.Y(
            "Detector:N",
            sort=None,
            title=None,
            axis=alt.Axis(labelColor=look.ink, domain=False, ticks=False, labelPadding=8),
        ),
        tooltip=["Detector:N", "Files lost:Q", "Result:N"],
    )
    bars = base.mark_bar(size=20, cornerRadiusEnd=4, color=look.blue)
    labels = base.mark_text(align="left", dx=6, color=look.ink).encode(text="Result:N")
    return alt.layer(bars, labels).properties(height=alt.Step(40), width="container")
