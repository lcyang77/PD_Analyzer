from __future__ import annotations

import math
from pathlib import Path

import numpy as np
import pytest

import parse_pd_csv as csv_core
from pd_analyzer_gui.services import (
    CaptureError,
    build_chinese_findings,
    export_capture,
    is_csv_capture,
    load_capture,
)

SAMPLE = Path(__file__).resolve().parents[1] / "source" / "不恢复充电.csv"
SQLITE_SAMPLE = Path(__file__).resolve().parents[1] / "source" / "pd_EPR.sqlite"


def test_parse_elapsed_seconds_variants() -> None:
    assert csv_core.parse_elapsed_seconds("0:00:00.000") == 0.0
    assert csv_core.parse_elapsed_seconds("0:04:56.000") == 296.0
    assert csv_core.parse_elapsed_seconds("1:02:03.5") == 3723.5
    assert csv_core.parse_elapsed_seconds("04:56.25") == 296.25
    assert csv_core.parse_elapsed_seconds("12.5") == 12.5
    assert csv_core.parse_elapsed_seconds("") is None
    assert csv_core.parse_elapsed_seconds("abc") is None
    assert csv_core.parse_elapsed_seconds("1:2:3:4") is None


def test_read_csv_table_sample() -> None:
    table = csv_core.read_csv_table(SAMPLE)
    assert table.count == 301
    assert table.skipped_rows == 0
    assert table.time_source == "elapsed"
    assert table.time_s[0] == 0.0
    assert table.time_s[-1] == 300.0
    assert table.power_derived is False
    assert math.isnan(table.channels["temp_c"][0])
    assert table.channels["vbus_v"][0] == pytest.approx(4.967291)
    assert table.channels["power_w"][0] == pytest.approx(0.00019869164)
    assert set(table.column_mapping) == {
        "elapsed",
        "unix",
        "vbus_v",
        "ibus_a",
        "dp_v",
        "dm_v",
        "cc1_v",
        "cc2_v",
        "temp_c",
        "charge_ah",
        "energy_wh",
        "power_w",
    }


def test_csv_analysis_summary() -> None:
    analysis = csv_core.load_csv_analysis(SAMPLE)
    chart = analysis["chart_summary"]
    assert analysis["packets"] == []
    assert analysis["capture_summary"]["packet_count"] == 0
    assert chart["row_count"] == 301
    assert 4.9 < chart["vbus_v"]["min"] <= chart["vbus_v"]["max"] < 5.1
    assert chart["sample_interval_s"]["median"] == pytest.approx(1.0)
    assert chart["power_peak"]["value_w"] == chart["power_w"]["max"]
    assert chart["charge_delta_ah"] == pytest.approx(
        0.003301575 - 1.1111111e-08, rel=1e-6
    )
    assert analysis["notes"]


def test_csv_analysis_time_filter() -> None:
    analysis = csv_core.load_csv_analysis(SAMPLE, (10.0, 20.0))
    assert analysis["time_filter"]["enabled"] is True
    assert analysis["chart_summary"]["row_count"] == 11
    assert analysis["chart_summary"]["time_s"]["min"] == 10.0
    assert analysis["chart_summary"]["time_s"]["max"] == 20.0


def test_service_loads_csv_document() -> None:
    document = load_capture(SAMPLE)
    assert document.schema.kind == "csv"
    assert document.curves.count == 301
    assert document.curves.power_w.shape == document.curves.time_s.shape
    assert document.curves.dp_v is not None
    assert document.curves.dm_v is not None
    assert document.curves.temp_c is not None
    assert np.isnan(document.curves.temp_c[0])
    assert np.isfinite(document.curves.temp_c[1:]).all()


def test_service_csv_time_filter() -> None:
    document = load_capture(SAMPLE, (100.0, 200.0))
    assert document.curves.count == 101
    assert document.curves.time_s[0] >= 100.0
    assert document.curves.time_s[-1] <= 200.0


def test_csv_chinese_findings() -> None:
    document = load_capture(SAMPLE)
    findings = build_chinese_findings(document)
    assert findings
    assert all(finding.endswith("。") for finding in findings)
    assert any("VBUS" in finding for finding in findings)
    assert any("mAh" in finding for finding in findings)
    assert any("温度" in finding for finding in findings)


def test_csv_export_writes_artifacts(tmp_path: Path) -> None:
    written = export_capture(SAMPLE, tmp_path)
    names = {path.name for path in written}
    assert "不恢复充电.curve.md" in names
    assert "不恢复充电.curve.json" in names
    assert all(path.exists() and path.stat().st_size > 0 for path in written)


def test_epoch_unix_missing_columns_and_bad_rows(tmp_path: Path) -> None:
    csv_path = tmp_path / "epoch.csv"
    csv_path.write_text(
        "Unix,VBUS,IBUS\n"
        "1700000000.0,5.0,1.0\n"
        "1700000001.0,9.0,2.0\n"
        "bad,broken,row\n"
        "1700000002.0,9.0,3.0\n",
        encoding="utf-8",
    )
    table = csv_core.read_csv_table(csv_path)
    assert table.count == 3
    assert table.skipped_rows == 1
    assert table.time_source == "unix"
    assert table.time_rebased is True
    assert table.time_s == [0.0, 1.0, 2.0]
    assert table.power_derived is True
    assert table.channels["power_w"] == [5.0, 18.0, 27.0]
    assert "temp_c" not in table.channels


def test_unsorted_rows_are_sorted_by_time(tmp_path: Path) -> None:
    csv_path = tmp_path / "unsorted.csv"
    csv_path.write_text(
        "ElapsedTime,VBUS,IBUS\n2.0,5.0,1.0\n1.0,4.0,0.5\n",
        encoding="utf-8",
    )
    table = csv_core.read_csv_table(csv_path)
    assert table.reordered is True
    assert table.time_s == [1.0, 2.0]
    assert table.channels["vbus_v"] == [4.0, 5.0]


def test_sniffing_and_dispatch() -> None:
    assert csv_core.looks_like_curve_csv(SAMPLE) is True
    assert csv_core.looks_like_curve_csv(SQLITE_SAMPLE) is False
    assert is_csv_capture(SAMPLE) is True
    assert is_csv_capture(SQLITE_SAMPLE) is False


def test_rejects_unrelated_csv(tmp_path: Path) -> None:
    csv_path = tmp_path / "other.csv"
    csv_path.write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(csv_core.CsvFormatError):
        csv_core.read_csv_table(csv_path)
    with pytest.raises(CaptureError):
        load_capture(csv_path)
