from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import numpy as np

import parse_pd_csv as csv_core
import parse_pd_sqlite as core

from .localization import message_label, packet_summary_zh, pdo_summary_zh


class CaptureError(RuntimeError):
    """A user-facing capture validation or loading failure."""


SQLITE_MAGIC = b"SQLite format 3\x00"


@dataclass(frozen=True)
class SchemaInfo:
    quick_check: str
    tables: dict[str, list[str]]
    kind: str = "sqlite"


@dataclass(frozen=True)
class CurveData:
    time_s: np.ndarray
    vbus_v: np.ndarray
    ibus_a: np.ndarray
    power_w: np.ndarray
    cc1_v: np.ndarray
    cc2_v: np.ndarray
    dp_v: np.ndarray | None = None
    dm_v: np.ndarray | None = None
    temp_c: np.ndarray | None = None
    charge_ah: np.ndarray | None = None
    energy_wh: np.ndarray | None = None

    @property
    def count(self) -> int:
        return int(self.time_s.size)


@dataclass(frozen=True)
class CaptureDocument:
    path: Path
    analysis: dict[str, Any]
    curves: CurveData
    schema: SchemaInfo
    time_range: core.TimeRange


def inspect_database(path: Path) -> SchemaInfo:
    path = path.expanduser().resolve()
    if not path.exists():
        raise CaptureError(f"文件不存在：{path}")
    if not path.is_file():
        raise CaptureError(f"所选路径不是文件：{path}")

    try:
        conn = core.connect_read_only(path)
    except sqlite3.Error as exc:
        raise CaptureError(f"无法以只读方式打开 SQLite 数据库：{exc}") from exc
    try:
        quick_row = conn.execute("pragma quick_check").fetchone()
        quick_check = str(quick_row[0]) if quick_row else "unknown"
        if quick_check.lower() != "ok":
            raise CaptureError(f"SQLite 完整性检查未通过：{quick_check}")
        table_names = [
            str(row[0])
            for row in conn.execute(
                "select name from sqlite_master where type='table' order by name"
            )
        ]
        tables = {name: core.table_columns(conn, name) for name in table_names}
    except sqlite3.Error as exc:
        raise CaptureError(f"读取 SQLite 结构失败：{exc}") from exc
    finally:
        conn.close()

    if "pd_chart" not in tables and "pd_table" not in tables:
        raise CaptureError("数据库中既没有 pd_chart，也没有 pd_table，无法识别为 PD 抓包。")

    required = {
        "pd_chart": {"time", "vbus", "ibus", "cc1", "cc2"},
        "pd_table": {"time", "vbus", "ibus", "raw"},
    }
    for table, expected in required.items():
        if table not in tables:
            continue
        normalized = {column.lower() for column in tables[table]}
        missing = sorted(expected - normalized)
        if missing:
            raise CaptureError(f"表 {table} 缺少必要字段：{', '.join(missing)}")
    return SchemaInfo(quick_check=quick_check, tables=tables)


def _empty_curves() -> CurveData:
    empty = np.array([], dtype=np.float64)
    return CurveData(empty, empty, empty, empty, empty, empty)


def load_curves(path: Path, time_range: core.TimeRange = None) -> CurveData:
    conn = core.connect_read_only(path)
    try:
        if not core.table_exists(conn, "pd_chart"):
            return _empty_curves()
        where, params = core.time_range_where(time_range)
        rows = conn.execute(
            f"select Time, VBUS, IBUS, CC1, CC2 from pd_chart where {where} order by Time, rowid",
            params,
        ).fetchall()
    finally:
        conn.close()
    if not rows:
        return _empty_curves()
    values = np.asarray(rows, dtype=np.float64)
    return CurveData(
        time_s=values[:, 0],
        vbus_v=values[:, 1],
        ibus_a=values[:, 2],
        power_w=values[:, 1] * values[:, 2],
        cc1_v=values[:, 3],
        cc2_v=values[:, 4],
    )


def _is_sqlite_file(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(len(SQLITE_MAGIC)) == SQLITE_MAGIC
    except OSError:
        return False


def is_csv_capture(path: Path) -> bool:
    """True when the file should be parsed as a power-meter curve CSV."""
    if _is_sqlite_file(path):
        return False
    if path.suffix.lower() == ".csv":
        return True
    return csv_core.looks_like_curve_csv(path)


def inspect_csv(path: Path) -> tuple[SchemaInfo, csv_core.CsvCurveTable]:
    if not path.exists():
        raise CaptureError(f"文件不存在：{path}")
    if not path.is_file():
        raise CaptureError(f"所选路径不是文件：{path}")
    try:
        table = csv_core.read_csv_table(path)
    except csv_core.CsvFormatError as exc:
        raise CaptureError(f"无法解析 CSV 曲线文件：{exc}") from exc
    except OSError as exc:
        raise CaptureError(f"读取 CSV 文件失败：{exc}") from exc
    schema = SchemaInfo(quick_check="ok", tables={"csv": table.columns}, kind="csv")
    return schema, table


def load_csv_capture(path: Path, time_range: core.TimeRange = None) -> CaptureDocument:
    path = path.expanduser().resolve()
    schema, table = inspect_csv(path)
    analysis = csv_core.build_csv_analysis(table, time_range)
    filtered = csv_core.filter_table(table, time_range)
    count = filtered.count

    def optional_array(key: str) -> np.ndarray | None:
        values = filtered.channels.get(key)
        if values is None:
            return None
        return np.asarray(values, dtype=np.float64)

    def required_array(key: str) -> np.ndarray:
        array = optional_array(key)
        if array is None:
            return np.full(count, np.nan, dtype=np.float64)
        return array

    curves = CurveData(
        time_s=np.asarray(filtered.time_s, dtype=np.float64),
        vbus_v=required_array("vbus_v"),
        ibus_a=required_array("ibus_a"),
        power_w=required_array("power_w"),
        cc1_v=required_array("cc1_v"),
        cc2_v=required_array("cc2_v"),
        dp_v=optional_array("dp_v"),
        dm_v=optional_array("dm_v"),
        temp_c=optional_array("temp_c"),
        charge_ah=optional_array("charge_ah"),
        energy_wh=optional_array("energy_wh"),
    )
    return CaptureDocument(path, analysis, curves, schema, time_range)


def load_capture(path: Path, time_range: core.TimeRange = None) -> CaptureDocument:
    path = path.expanduser().resolve()
    if is_csv_capture(path):
        return load_csv_capture(path, time_range)
    schema = inspect_database(path)
    try:
        # A timestamp copied from the table must select the same SQLite REAL at either boundary.
        analysis = core.load_analysis(path, time_range, exact_packet_times=True)
        curves = load_curves(path, time_range)
    except (sqlite3.Error, TypeError, ValueError) as exc:
        raise CaptureError(f"解析抓包失败：{exc}") from exc
    return CaptureDocument(path, analysis, curves, schema, time_range)


def build_csv_findings(document: CaptureDocument) -> list[str]:
    analysis = document.analysis
    chart = analysis.get("chart_summary") or {}
    source = analysis.get("source") or {}
    time_stats = chart.get("time_s") or {}
    interval = (chart.get("sample_interval_s") or {}).get("median")
    num = core.format_num

    findings = [
        (
            f"CSV 曲线记录共 {chart.get('row_count', 0)} 个采样点，"
            f"时长 {num(time_stats.get('duration'))} 秒，"
            f"采样间隔中位数 {num(interval)} 秒。"
        )
    ]

    vbus = chart.get("vbus_v") or {}
    ibus = chart.get("ibus_a") or {}
    if vbus.get("min") is not None or ibus.get("min") is not None:
        findings.append(
            f"VBUS 范围 {num(vbus.get('min'))}–{num(vbus.get('max'))} V"
            f"（平均 {num(vbus.get('avg'))} V），"
            f"IBUS 范围 {num(ibus.get('min'))}–{num(ibus.get('max'))} A"
            f"（平均 {num(ibus.get('avg'))} A）。"
        )

    power = chart.get("power_w") or {}
    if power.get("avg") is not None:
        sentence = f"功率平均 {num(power.get('avg'))} W"
        peak = chart.get("power_peak") or {}
        if peak.get("value_w") is not None:
            sentence += (
                f"，峰值 {num(peak.get('value_w'))} W（出现在 {num(peak.get('time_s'))} 秒）"
            )
        findings.append(sentence + "。")

    charge_delta = chart.get("charge_delta_ah")
    energy_delta = chart.get("energy_delta_wh")
    if charge_delta is not None or energy_delta is not None:
        findings.append(
            f"本段累计充入电量 {num((charge_delta or 0.0) * 1000.0)} mAh，"
            f"能量 {num(energy_delta)} Wh。"
        )

    temp = chart.get("temp_c") or {}
    if temp.get("min") is not None:
        findings.append(
            f"设备温度范围 {num(temp.get('min'), 1)}–{num(temp.get('max'), 1)} ℃。"
        )

    dp = chart.get("dp_v") or {}
    dm = chart.get("dm_v") or {}
    if dp.get("avg") is not None or dm.get("avg") is not None:
        findings.append(
            f"D+ 平均 {num(dp.get('avg'))} V，D− 平均 {num(dm.get('avg'))} V。"
        )

    cc1 = chart.get("cc1_v") or {}
    cc2 = chart.get("cc2_v") or {}
    if cc1.get("avg") is not None or cc2.get("avg") is not None:
        findings.append(
            f"CC1 平均 {num(cc1.get('avg'))} V，CC2 平均 {num(cc2.get('avg'))} V。"
        )

    if source.get("skipped_rows"):
        findings.append(f"有 {source['skipped_rows']} 行缺少有效时间戳，已跳过。")
    if source.get("power_derived_from_v_times_i"):
        findings.append("文件没有功率列，功率由 VBUS×IBUS 计算得出。")
    findings.append("该文件为功率计曲线导出，不包含 PD 协议包。")
    return findings


def build_chinese_findings(document: CaptureDocument) -> list[str]:
    if document.schema.kind == "csv":
        return build_csv_findings(document)
    analysis = document.analysis
    capture = analysis.get("capture_summary") or {}
    packets = analysis.get("packets") or []
    chart = analysis.get("chart_summary") or {}
    findings = [
        (
            f"协议时间范围为 {capture.get('first_packet_time_s', '-')} 至 "
            f"{capture.get('last_packet_time_s', '-')} 秒，共 {capture.get('packet_count', 0)} 个包。"
        )
    ]
    counts = capture.get("pd_message_counts") or {}
    if counts:
        findings.append(
            "消息统计："
            + "，".join(f"{message_label(name, False)} {count}" for name, count in counts.items())
            + "。"
        )

    completed_caps = [
        packet
        for packet in packets
        if (packet.get("pd") or {}).get("message_name")
        in {"Source_Capabilities", "EPR_Source_Capabilities"}
        and (packet.get("decoded") or {}).get("pdos")
    ]
    if completed_caps:
        pdos = (completed_caps[-1].get("decoded") or {}).get("pdos") or []
        findings.append(
            "最近一次完整源能力："
            + "；".join(pdo_summary_zh(pdo) for pdo in pdos if pdo.get("raw") != "0x00000000")
            + "。"
        )

    requests = [
        packet
        for packet in packets
        if (packet.get("pd") or {}).get("message_name") in {"Request", "EPR_Request"}
    ]
    if requests:
        findings.append("最近一次供电请求：" + packet_summary_zh(requests[-1]) + "。")

    if chart:
        findings.append(
            f"VBUS 范围 {chart['vbus_v']['min']}–{chart['vbus_v']['max']} V，"
            f"IBUS 范围 {chart['ibus_a']['min']}–{chart['ibus_a']['max']} A。"
        )
    incomplete = [
        packet
        for packet in packets
        if (packet.get("decoded") or {}).get("extended_reassembly", {}).get("status")
        == "partial"
    ]
    if incomplete:
        findings.append(
            f"检测到 {len(incomplete)} 个扩展消息中间分块；完整性需结合其后分块判断。"
        )
    return findings


def export_sqlite_clip(
    path: Path, destination: Path, time_range: core.TimeRange | None = None
) -> Path:
    """Write a standalone capture directly from the original SQLite rows."""
    path = path.expanduser().resolve()
    destination = destination.expanduser().resolve()
    if path == destination or (destination.exists() and path.samefile(destination)):
        raise CaptureError("请选择其他文件名，以免覆盖原始抓包。")
    if not _is_sqlite_file(path):
        raise CaptureError("截取功能需要 SQLite 抓包文件。")
    time_range = core.normalize_time_range(*(time_range or (None, None)))
    where, params = core.time_range_where(time_range)

    with TemporaryDirectory(dir=destination.parent, prefix=".pd-clip-") as directory:
        staged = Path(directory) / "clip.sqlite"
        with closing(sqlite3.connect(staged.as_uri(), uri=True)) as conn, conn:
            conn.execute("attach database ? as capture", (path.as_uri() + "?mode=ro",))
            conn.execute("begin")  # Read both capture tables from one snapshot.
            tables = conn.execute(
                "select name, sql from capture.sqlite_schema where type='table' "
                "and name in ('pd_chart', 'pd_table', 'pd_table_key')"
            ).fetchall()
            matched = 0
            for table, create_sql in tables:
                conn.execute(create_sql)
                columns = core.table_columns(conn, table)
                is_data = table in {"pd_chart", "pd_table"}
                # The standard key table has no timestamp or defined packet reference.
                if is_data or time_range is None or "time" in (col.lower() for col in columns):
                    fields = ", ".join(core.quote_identifier(col) for col in columns)
                    if is_data:
                        fields = "rowid, " + fields  # Tie-breaker for identical timestamps.
                    inserted = conn.execute(
                        f"insert into main.{table} ({fields}) "
                        f"select {fields} from capture.{table} where {where}", params
                    ).rowcount
                    if is_data:
                        matched += inserted
                for (index_sql,) in conn.execute(
                    "select sql from capture.sqlite_schema "
                    "where type='index' and tbl_name=? and sql is not null", (table,)
                ):
                    conn.execute(index_sql)
            if not matched:
                raise CaptureError("所选时间范围内没有协议包或曲线采样，请调整起止时间。")
            for pragma in ("application_id", "user_version"):
                value = conn.execute(f"pragma capture.{pragma}").fetchone()[0]
                conn.execute(f"pragma main.{pragma} = {value}")

        # Publish only after commit and close. Old SQLite journals could otherwise
        # be replayed against the new database after replacement.
        if any(Path(str(destination) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
            raise CaptureError("目标文件带有 SQLite 日志。请关闭正在使用它的程序或另选文件名。")
        staged.replace(destination)
    return destination


def export_capture(
    path: Path,
    out_dir: Path,
    time_range: core.TimeRange = None,
) -> list[Path]:
    path = path.expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    json_kwargs = {"ensure_ascii": False, "indent": 2}
    if is_csv_capture(path):
        analysis = csv_core.load_csv_analysis(path, time_range)
        stem = core.stem_with_time_range(path.stem, time_range)
        markdown_path = out_dir / f"{stem}.curve.md"
        json_path = out_dir / f"{stem}.curve.json"
        core.write_text(markdown_path, csv_core.render_markdown(analysis))
        core.write_text(json_path, json.dumps(analysis, **json_kwargs))
        return [markdown_path, json_path]
    analysis = core.load_analysis(path, time_range)
    stem = core.stem_with_time_range(path.stem, time_range)
    markdown_path = out_dir / f"{stem}.codex.md"
    json_path = out_dir / f"{stem}.codex.json"
    core.write_text(markdown_path, core.render_markdown(analysis))
    core.write_text(json_path, json.dumps(analysis, **json_kwargs))
    written = [markdown_path, json_path]
    written.extend(
        core.write_chart_artifacts(
            path,
            out_dir,
            stem,
            "all",
            160,
            json_kwargs,
            time_range,
        )
    )
    return written

