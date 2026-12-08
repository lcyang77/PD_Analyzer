from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

import parse_pd_sqlite as core
from pd_analyzer_gui.localization import message_label, packet_summary_zh
from pd_analyzer_gui.services import (
    CaptureError,
    build_chinese_findings,
    export_capture,
    export_sqlite_clip,
    load_capture,
)

SAMPLE = Path(__file__).resolve().parents[1] / "source" / "pd_EPR.sqlite"


def test_capture_service_loads_curves_and_schema() -> None:
    document = load_capture(SAMPLE)
    assert document.schema.quick_check == "ok"
    assert document.curves.count == 872
    assert document.analysis["capture_summary"]["packet_count"] == 124
    assert document.curves.power_w.shape == document.curves.time_s.shape


def test_time_filtered_capture() -> None:
    document = load_capture(SAMPLE, (2.3, 2.4))
    assert document.analysis["time_filter"]["enabled"] is True
    assert all(2.3 <= packet["time_s"] <= 2.4 for packet in document.analysis["packets"])
    assert document.curves.count > 0
    assert document.curves.time_s[0] >= 2.3
    assert document.curves.time_s[-1] <= 2.4


def test_chinese_localization_and_findings() -> None:
    document = load_capture(SAMPLE)
    assert message_label("EPR_Request") == "EPR 供电请求（EPR_Request）"
    request = next(
        packet
        for packet in document.analysis["packets"]
        if (packet.get("pd") or {}).get("message_name") == "EPR_Request"
    )
    assert "请求 PDO1" in packet_summary_zh(request)
    findings = build_chinese_findings(document)
    assert any("EPR AVS" in finding for finding in findings)
    assert all(finding.endswith("。") for finding in findings)


def test_export_service_writes_all_artifacts(tmp_path: Path) -> None:
    written = export_capture(SAMPLE, tmp_path)
    names = {path.name for path in written}
    assert "pd_EPR.codex.md" in names
    assert "pd_EPR.codex.json" in names
    assert "pd_EPR.chart.raw.csv" in names
    assert "pd_EPR.chart.index.md" in names
    assert "pd_EPR.chart.events.json" in names
    assert all(path.exists() and path.stat().st_size > 0 for path in written)


@pytest.mark.parametrize("bounds", [(2.3, 2.4), (2.365, 2.365), (None, 0.3), (7.9, None), None])
def test_sqlite_clip_matches_original_rows(tmp_path: Path, bounds: core.TimeRange | None) -> None:
    output = tmp_path / "抓包 #1.sqlite"
    assert export_sqlite_clip(SAMPLE, output, bounds) == output
    assert list(tmp_path.iterdir()) == [output]

    document = load_capture(output)
    start, end = bounds or (None, None)
    with closing(core.connect_read_only(SAMPLE)) as src, closing(core.connect_read_only(output)) as db:
        assert document.schema.quick_check == "ok"
        for table, count in (("pd_chart", document.curves.count), ("pd_table", len(document.analysis["packets"]))):
            select = f"select rowid, * from {table} order by Time, rowid"
            expected = [
                row for row in src.execute(select)
                if (start is None or start <= row[1]) and (end is None or row[1] <= end)
            ]
            assert db.execute(select).fetchall() == expected
            assert count == len(expected)
        assert db.execute("select * from pd_table_key").fetchall() == []


def test_sqlite_clip_preserves_extended_packet_table(tmp_path: Path) -> None:
    source = tmp_path / "原始 #1.sqlite"
    with closing(sqlite3.connect(source)) as db, db:
        db.executescript("""
            create table pd_table(id integer primary key, Time real, Vbus real, Ibus real,
                                  Raw blob, "D+" real, tag text generated always as (hex(Raw)));
            create index packet_times on pd_table(Time);
            insert into pd_table values (18, 1.123456789, 5, 0, x'01', 0.12);
            insert into pd_table values (25, 2, 5, 0, x'02', 0.24);
            create table pd_table_key(key integer);
            insert into pd_table_key values(18);
            create table other_data(value);
            pragma user_version=3;
        """)
    output = tmp_path / "clip.sqlite"
    export_sqlite_clip(source, output, (1.123456789, 1.123456789))
    with closing(core.connect_read_only(output)) as db:
        assert db.execute("select * from pd_table").fetchall() == [
            (18, 1.123456789, 5.0, 0.0, b"\x01", 0.12, "01")
        ]
        assert not core.table_exists(db, "pd_chart")
        assert not core.table_exists(db, "other_data")
        assert db.execute("select * from pd_table_key").fetchall() == []
        assert db.execute("pragma index_list(pd_table)").fetchone()[1] == "packet_times"
        assert db.execute("pragma user_version").fetchone() == (3,)
    assert len(load_capture(output).analysis["packets"]) == 1
    export_sqlite_clip(source, output)
    with closing(core.connect_read_only(output)) as db:
        assert db.execute("select key from pd_table_key").fetchall() == [(18,)]


def test_sqlite_clip_with_only_chart_and_timed_keys(tmp_path: Path) -> None:
    source = tmp_path / "curve.db"
    with closing(sqlite3.connect(source)) as db, db:
        db.executescript("""
            create table pd_chart(Time real, VBUS real, IBUS real, CC1 real, CC2 real);
            insert into pd_chart values (2, 5, 0, 0, 0);
            create table pd_table_key(Time real, key integer);
            insert into pd_table_key values(1, 10), (2, 20), (3, 30);
        """)
    output = tmp_path / "curve.clip.sqlite"
    export_sqlite_clip(source, output, (2, 2))
    assert load_capture(output).curves.count == 1
    with closing(core.connect_read_only(output)) as db:
        assert db.execute("select key from pd_table_key").fetchall() == [(20,)]
        assert not core.table_exists(db, "pd_table")


def test_failed_sqlite_clip_protects_source_and_destination(tmp_path: Path) -> None:
    source = tmp_path / "original.sqlite"
    original = SAMPLE.read_bytes()
    source.write_bytes(original)
    output = tmp_path / "existing.sqlite"
    output.write_bytes(b"previous export")
    with pytest.raises(CaptureError, match="原始抓包"):
        export_sqlite_clip(source, source, (2, 3))
    with pytest.raises(CaptureError, match="没有协议包或曲线采样"):
        export_sqlite_clip(source, output, (20, 25))
    for bounds in ((3, 2), (float("nan"), None)):
        with pytest.raises(ValueError):
            export_sqlite_clip(source, output, bounds)
    assert source.read_bytes() == original
    assert output.read_bytes() == b"previous export"
    assert set(tmp_path.iterdir()) == {source, output}

