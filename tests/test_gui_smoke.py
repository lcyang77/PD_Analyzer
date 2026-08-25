from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from pd_analyzer_gui.main_window import MainWindow
from pd_analyzer_gui.services import load_capture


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

