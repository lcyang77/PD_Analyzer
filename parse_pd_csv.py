#!/usr/bin/env python3
"""Parse USB power-meter curve CSV exports into Codex-friendly analysis dicts.

The target file shape is the 1-sample-per-line export produced by POWER-Z /
Shizuku style USB testers:

  ElapsedTime,Unix,VBUS,IBUS,DP,DM,CC1,CC2,TEMP,CHARGE,ENERGY,PWR
  0:00:00.000, 0.000,4.967291,4e-05,2.5774,2.5785,0.0641,0.0004,,1.1e-08,5.5e-08,0.0002

Column order and presence vary between firmware versions, so columns are
located by name (case/punctuation-insensitive). Values that are missing or
unparseable become NaN; rows without a usable timestamp are skipped and
counted. These files carry analog curves only - no PD protocol packets.
"""

from __future__ import annotations

import csv
import math
import statistics
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from parse_pd_sqlite import (
    TimeRange,
    find_column,
    format_num,
    round_float,
    time_range_contains,
    time_range_metadata,
)


class CsvFormatError(ValueError):
    """The file cannot be interpreted as a power-meter curve CSV."""


CSV_COLUMN_CANDIDATES: dict[str, list[str]] = {
    "elapsed": ["ElapsedTime", "Elapsed_Time", "Elapsed", "Time"],
    "unix": ["Unix", "UnixTime", "Timestamp", "time_s"],
    "vbus_v": ["VBUS", "Vbus", "Voltage", "VBUS(V)", "vbus_v"],
    "ibus_a": ["IBUS", "Ibus", "Current", "IBUS(A)", "ibus_a"],
    "dp_v": ["DP", "D+", "DP(V)", "dp_v", "dplus"],
    "dm_v": ["DM", "D-", "DM(V)", "dm_v", "dminus"],
    "cc1_v": ["CC1", "CC1(V)", "cc1_v"],
    "cc2_v": ["CC2", "CC2(V)", "cc2_v"],
    "temp_c": ["TEMP", "Temperature", "TEMP(C)", "temp_c"],
    "charge_ah": ["CHARGE", "Capacity", "CHARGE(Ah)", "charge_ah"],
    "energy_wh": ["ENERGY", "ENERGY(Wh)", "energy_wh"],
    "power_w": ["PWR", "POWER", "PWR(W)", "power_w"],
}

# Channel keys in stable presentation order. "power_w" may be derived.
CHANNEL_KEYS: tuple[str, ...] = (
    "vbus_v",
    "ibus_a",
    "power_w",
    "dp_v",
    "dm_v",
    "cc1_v",
    "cc2_v",
    "temp_c",
    "charge_ah",
    "energy_wh",
)

CHANNEL_UNITS: dict[str, str] = {
    "vbus_v": "V",
    "ibus_a": "A",
    "power_w": "W",
    "dp_v": "V",
    "dm_v": "V",
    "cc1_v": "V",
    "cc2_v": "V",
    "temp_c": "°C",
    "charge_ah": "Ah",
    "energy_wh": "Wh",
}

CHANNEL_TITLES: dict[str, str] = {
    "vbus_v": "VBUS",
    "ibus_a": "IBUS",
    "power_w": "Power",
    "dp_v": "D+",
    "dm_v": "D-",
    "cc1_v": "CC1",
    "cc2_v": "CC2",
    "temp_c": "Temperature",
    "charge_ah": "Charge",
    "energy_wh": "Energy",
}

# Unix values at or above this are treated as epoch timestamps and rebased to 0.
EPOCH_THRESHOLD_S = 1e8


@dataclass
class CsvCurveTable:
    path: Path
    columns: list[str]
    column_mapping: dict[str, str]
    time_s: list[float]
    channels: dict[str, list[float]]
    skipped_rows: int
    time_source: str
    time_rebased: bool
    reordered: bool
    power_derived: bool

    @property
    def count(self) -> int:
        return len(self.time_s)


def parse_elapsed_seconds(text: str) -> float | None:
    """Parse 'H:MM:SS.sss', 'MM:SS.sss', or plain seconds into float seconds."""
    value = text.strip()
    if not value:
        return None
    if ":" not in value:
        try:
            number = float(value)
        except ValueError:
            return None
        return number if math.isfinite(number) else None
    parts = value.split(":")
    if len(parts) not in {2, 3} or any(part.strip() == "" for part in parts):
        return None
    try:
        seconds = float(parts[-1])
        minutes = int(parts[-2])
        hours = int(parts[-3]) if len(parts) == 3 else 0
    except ValueError:
        return None
    if hours < 0 or minutes < 0 or seconds < 0:
        return None
    total = hours * 3600.0 + minutes * 60.0 + seconds
    return total if math.isfinite(total) else None


def _parse_float(text: str) -> float:
    value = text.strip()
    if not value:
        return math.nan
    try:
        return float(value)
    except ValueError:
        return math.nan


def map_csv_header(columns: list[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for key, candidates in CSV_COLUMN_CANDIDATES.items():
        column = find_column(columns, candidates)
        if column is not None:
            mapping[key] = column
    return mapping


def looks_like_curve_csv(path: Path) -> bool:
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            header = next(csv.reader(handle), None)
    except (OSError, csv.Error, UnicodeError):
        return False
    if not header:
        return False
    mapping = map_csv_header([cell.strip() for cell in header])
    return "vbus_v" in mapping and "ibus_a" in mapping


def read_csv_table(path: Path) -> CsvCurveTable:
    path = Path(path)
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.reader(handle)
            header = next(reader, None)
            if header is None:
                raise CsvFormatError("文件为空，没有 CSV 表头。")
            columns = [cell.strip() for cell in header]
            mapping = map_csv_header(columns)
            if "vbus_v" not in mapping or "ibus_a" not in mapping:
                raise CsvFormatError(
                    "表头中找不到 VBUS/IBUS 列，不是可识别的功率计曲线 CSV。"
                )

            index_of = {column: position for position, column in enumerate(columns)}
            positions = {key: index_of[column] for key, column in mapping.items()}
            channel_keys = [key for key in CHANNEL_KEYS if key in positions]
            has_elapsed = "elapsed" in positions
            has_unix = "unix" in positions

            times: list[float] = []
            channels: dict[str, list[float]] = {key: [] for key in channel_keys}
            skipped = 0
            for row in reader:
                if not row or all(not cell.strip() for cell in row):
                    continue
                time_value: float | None = None
                if has_elapsed and len(row) > positions["elapsed"]:
                    time_value = parse_elapsed_seconds(row[positions["elapsed"]])
                if time_value is None and has_unix and len(row) > positions["unix"]:
                    unix_value = _parse_float(row[positions["unix"]])
                    if math.isfinite(unix_value):
                        time_value = unix_value
                if time_value is None:
                    if has_elapsed or has_unix:
                        skipped += 1
                        continue
                    time_value = float(len(times))
                times.append(time_value)
                for key in channel_keys:
                    position = positions[key]
                    value = _parse_float(row[position]) if len(row) > position else math.nan
                    channels[key].append(value)
    except csv.Error as exc:
        raise CsvFormatError(f"CSV 语法错误：{exc}") from exc

    if not times:
        raise CsvFormatError("CSV 中没有可解析的数据行。")

    if has_elapsed:
        time_source = "elapsed"
    elif has_unix:
        time_source = "unix"
    else:
        time_source = "index"

    rebased = False
    if time_source == "unix" and min(times) >= EPOCH_THRESHOLD_S:
        base = min(times)
        times = [value - base for value in times]
        rebased = True

    reordered = any(later < earlier for earlier, later in zip(times, times[1:]))
    if reordered:
        order = sorted(range(len(times)), key=times.__getitem__)
        times = [times[index] for index in order]
        channels = {
            key: [values[index] for index in order] for key, values in channels.items()
        }

    power_derived = False
    if "power_w" not in channels:
        channels["power_w"] = [
            vbus * ibus if math.isfinite(vbus) and math.isfinite(ibus) else math.nan
            for vbus, ibus in zip(channels["vbus_v"], channels["ibus_a"])
        ]
        power_derived = True

    return CsvCurveTable(
        path=path,
        columns=columns,
        column_mapping=mapping,
        time_s=times,
        channels=channels,
        skipped_rows=skipped,
        time_source=time_source,
        time_rebased=rebased,
        reordered=reordered,
        power_derived=power_derived,
    )


def filter_table(table: CsvCurveTable, time_range: TimeRange | None) -> CsvCurveTable:
    if time_range is None:
        return table
    keep = [
        index
        for index, time_s in enumerate(table.time_s)
        if time_range_contains(time_s, time_range)
    ]
    return replace(
        table,
        time_s=[table.time_s[index] for index in keep],
        channels={
            key: [values[index] for index in keep]
            for key, values in table.channels.items()
        },
    )


def channel_stats(values: list[float]) -> dict[str, Any]:
    finite = [value for value in values if math.isfinite(value)]
    if not finite:
        return {"min": None, "max": None, "avg": None, "finite_count": 0}
    return {
        "min": round_float(min(finite)),
        "max": round_float(max(finite)),
        "avg": round_float(statistics.fmean(finite)),
        "finite_count": len(finite),
    }


def _accumulated_delta(values: list[float]) -> float | None:
    finite = [value for value in values if math.isfinite(value)]
    if len(finite) < 2:
        return None
    return finite[-1] - finite[0]


def build_csv_analysis(
    table: CsvCurveTable,
    time_range: TimeRange | None = None,
) -> dict[str, Any]:
    filtered = filter_table(table, time_range)
    times = filtered.time_s
    intervals = [later - earlier for earlier, later in zip(times, times[1:]) if later >= earlier]

    chart: dict[str, Any] = {
        "row_count": filtered.count,
        "time_filter": time_range_metadata(time_range),
        "time_s": {
            "min": round_float(min(times)) if times else None,
            "max": round_float(max(times)) if times else None,
            "duration": round_float(max(times) - min(times)) if times else None,
        },
        "sample_interval_s": {
            "median": round_float(statistics.median(intervals), 6) if intervals else None,
            "min": round_float(min(intervals), 6) if intervals else None,
            "max": round_float(max(intervals), 6) if intervals else None,
        },
    }
    for key in CHANNEL_KEYS:
        if key in filtered.channels:
            chart[key] = channel_stats(filtered.channels[key])

    power = filtered.channels.get("power_w") or []
    peak_index = max(
        (index for index in range(len(power)) if math.isfinite(power[index])),
        key=lambda index: power[index],
        default=None,
    )
    if peak_index is not None:
        chart["power_peak"] = {
            "time_s": round_float(times[peak_index]),
            "value_w": round_float(power[peak_index]),
        }

    charge_delta = _accumulated_delta(filtered.channels.get("charge_ah", []))
    if charge_delta is not None:
        chart["charge_delta_ah"] = round_float(charge_delta, 9)
    energy_delta = _accumulated_delta(filtered.channels.get("energy_wh", []))
    if energy_delta is not None:
        chart["energy_delta_wh"] = round_float(energy_delta, 9)

    analysis: dict[str, Any] = {
        "source": {
            "path": str(table.path),
            "size_bytes": table.path.stat().st_size if table.path.exists() else None,
            "format": "power-meter-curve-csv",
            "columns": table.columns,
            "column_mapping": table.column_mapping,
            "time_source": table.time_source,
            "time_rebased_to_zero": table.time_rebased,
            "reordered_by_time": table.reordered,
            "power_derived_from_v_times_i": table.power_derived,
            "skipped_rows": table.skipped_rows,
            "total_rows": table.count,
        },
        "time_filter": time_range_metadata(time_range, {"csv_rows": filtered.count}),
        "capture_summary": {
            "packet_count": 0,
            "first_packet_time_s": None,
            "last_packet_time_s": None,
            "pd_message_counts": {},
        },
        "chart_summary": chart,
        "packets": [],
    }
    analysis["notes"] = build_csv_notes(analysis)
    return analysis


def load_csv_analysis(path: Path, time_range: TimeRange | None = None) -> dict[str, Any]:
    return build_csv_analysis(read_csv_table(Path(path)), time_range)


def build_csv_notes(analysis: dict[str, Any]) -> list[str]:
    source = analysis["source"]
    chart = analysis["chart_summary"]
    time_stats = chart.get("time_s") or {}
    notes = [
        (
            f"Power-meter curve CSV with {chart.get('row_count', 0)} samples over "
            f"{format_num(time_stats.get('duration'))}s; this format carries analog "
            "curves only, no PD protocol packets."
        )
    ]
    if source.get("skipped_rows"):
        notes.append(
            f"{source['skipped_rows']} row(s) had no usable timestamp and were skipped."
        )
    if source.get("time_rebased_to_zero"):
        notes.append("Unix epoch timestamps were rebased so the capture starts at 0s.")
    if source.get("reordered_by_time"):
        notes.append("Rows were not monotonically increasing in time and were re-sorted.")
    if source.get("power_derived_from_v_times_i"):
        notes.append("No power column present; power was computed as VBUS * IBUS.")
    peak = chart.get("power_peak")
    if peak:
        notes.append(
            f"Peak power {format_num(peak.get('value_w'))}W at {format_num(peak.get('time_s'))}s."
        )
    charge_delta = chart.get("charge_delta_ah")
    energy_delta = chart.get("energy_delta_wh")
    if charge_delta is not None or energy_delta is not None:
        notes.append(
            "Accumulated over the selected range: "
            f"charge {format_num((charge_delta or 0.0) * 1000.0)}mAh, "
            f"energy {format_num(energy_delta)}Wh."
        )
    return notes


def render_markdown(analysis: dict[str, Any]) -> str:
    source = analysis["source"]
    chart = analysis["chart_summary"]
    time_filter = analysis.get("time_filter") or {}
    time_stats = chart.get("time_s") or {}
    interval = chart.get("sample_interval_s") or {}

    lines: list[str] = []
    lines.append("# Power Meter CSV Capture Report")
    lines.append("")
    lines.append("## Source")
    lines.append("")
    lines.append(f"- Path: `{source['path']}`")
    lines.append(f"- Size: {source.get('size_bytes')} bytes")
    lines.append(f"- Columns: `{', '.join(source.get('columns') or [])}`")
    lines.append(f"- Time source: {source.get('time_source')}")
    lines.append(f"- Rows: {source.get('total_rows')} (skipped {source.get('skipped_rows', 0)})")
    if time_filter.get("enabled"):
        lines.append(
            f"- Time filter: {format_num(time_filter.get('start_time_s'))}s "
            f"to {format_num(time_filter.get('end_time_s'))}s "
            f"({chart.get('row_count')} rows matched)"
        )
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    for note in analysis.get("notes") or []:
        lines.append(f"- {note}")
    lines.append("")
    lines.append("## Curve Summary")
    lines.append("")
    lines.append(
        f"- Samples: {chart.get('row_count')} · time {format_num(time_stats.get('min'))}s "
        f"to {format_num(time_stats.get('max'))}s "
        f"(duration {format_num(time_stats.get('duration'))}s, "
        f"median interval {format_num(interval.get('median'))}s)"
    )
    lines.append("")
    lines.append("| Channel | Unit | Min | Max | Avg |")
    lines.append("| --- | --- | --- | --- | --- |")
    for key in CHANNEL_KEYS:
        stats = chart.get(key)
        if not stats:
            continue
        lines.append(
            f"| {CHANNEL_TITLES[key]} | {CHANNEL_UNITS[key]} | "
            f"{format_num(stats.get('min'), 6)} | {format_num(stats.get('max'), 6)} | "
            f"{format_num(stats.get('avg'), 6)} |"
        )
    lines.append("")
    return "\n".join(lines)
