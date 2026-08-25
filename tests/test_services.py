from __future__ import annotations

from pathlib import Path

from pd_analyzer_gui.localization import message_label, packet_summary_zh
from pd_analyzer_gui.services import build_chinese_findings, export_capture, load_capture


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

