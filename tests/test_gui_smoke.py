from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QCoreApplication, QRectF
from PySide6.QtWidgets import QApplication

from pd_analyzer_gui.main_window import MainWindow
from pd_analyzer_gui.services import load_capture
from pd_analyzer_gui.ui_translation import install_chinese_ui

SAMPLE = Path(__file__).resolve().parents[1] / "source" / "pd_EPR.sqlite"
CSV_SAMPLE = Path(__file__).resolve().parents[1] / "source" / "不恢复充电.csv"


def test_main_window_accepts_loaded_capture() -> None:
    app = QApplication.instance() or QApplication([])
    document = load_capture(SAMPLE)
    window = MainWindow()
    window.document = document
    window.packet_model.set_packets(document.analysis["packets"])
    window.waveform.set_document(document)
    window._update_overview(document)

    assert window.tabs.count() == 3
    assert window.packet_model.rowCount() == 124
    assert window.packet_proxy.rowCount() == 62  # GoodCRC is hidden by default
    assert window.cards["samples"].value_label.text() == "872"

    window.tabs.setCurrentIndex(2)
    window.packet_table.selectRow(0)
    app.processEvents()
    assert window.packet_detail._packet is not None
    assert window.packet_detail.tree.topLevelItemCount() == 3
    window.close()


def test_main_window_accepts_csv_capture() -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow()

    document = load_capture(CSV_SAMPLE)
    window.document = document
    window.packet_model.set_packets(document.analysis["packets"])
    window.waveform.set_document(document)
    window._update_overview(document)
    app.processEvents()

    # CSV carries VBUS/IBUS/power/CC plus D+/D- and temperature rows.
    assert len(window.waveform._visible_plots) == 6
    assert window.packet_model.rowCount() == 0
    assert window.cards["samples"].value_label.text() == "301"
    assert window.cards["packets"].value_label.text() == "无（CSV）"
    assert "301" in window.waveform.range_label.text()

    # Switching back to a SQLite capture drops the CSV-only rows again.
    sqlite_document = load_capture(SAMPLE)
    window.document = sqlite_document
    window.waveform.set_document(sqlite_document)
    app.processEvents()
    assert len(window.waveform._visible_plots) == 4
    window.close()


def test_waveform_zoom_only_scales_time_axis() -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    document = load_capture(SAMPLE)
    window.document = document
    window.waveform.set_document(document)
    app.processEvents()

    for plot in window.waveform.plots:
        box = plot.getViewBox()
        assert box.state["mouseEnabled"] == [True, False]
        assert box.state["autoVisibleOnly"][1] is True

    box = window.waveform.plots[0].getViewBox()
    # Wheel zoom scales X only and must leave the Y axis auto-ranging.
    box.scaleBy((0.25, None))
    assert box.autoRangeEnabled() == [False, True]

    # Rectangle zoom (1-button mouse mode) must not touch the Y range either.
    box.showAxRect(QRectF(1.0, 0.0, 2.0, 3.0))
    assert box.autoRangeEnabled() == [False, True]
    assert box.viewRange()[0] == pytest.approx([1.0, 3.0])

    window.waveform.reset_view()
    assert box.autoRangeEnabled() == [True, True]
    window.close()


def test_context_menus_translated_to_chinese() -> None:
    app = QApplication.instance() or QApplication([])
    install_chinese_ui(app)
    window = MainWindow()

    plot = window.waveform.plots[0]
    menu_texts = [action.text() for action in plot.getViewBox().menu.actions()]
    assert menu_texts[:4] == ["显示全部", "X 轴", "Y 轴", "鼠标模式"]
    assert plot.ctrlMenu.title() == "绘图选项"
    assert [action.text() for action in plot.ctrlMenu.actions()] == [
        "变换",
        "降采样",
        "平均",
        "透明度",
        "网格",
        "数据点",
    ]
    assert window.waveform.canvas.scene().contextMenu[0].text() == "导出…"
    # Standard Qt strings come from the bundled qtbase_zh_CN catalog.
    assert QCoreApplication.translate("QPlatformTheme", "Cancel") == "取消"
    window.close()

