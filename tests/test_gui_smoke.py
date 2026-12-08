from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from time import monotonic

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QCoreApplication, QItemSelectionModel, QRectF, QSettings, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QFileDialog, QMenu, QMessageBox

import parse_pd_sqlite as core
from pd_analyzer_gui.main_window import MainWindow
from pd_analyzer_gui.models import PacketTableModel
from pd_analyzer_gui.services import export_sqlite_clip, load_capture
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


def test_gui_exports_typed_range_without_applying(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    window.settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    output_dir = tmp_path / "exports"
    output_dir.mkdir()
    output = output_dir / "区间.sqlite"
    warnings = []
    errors = []
    monkeypatch.setattr(QMessageBox, "information", lambda *args: None)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: warnings.append(args[2]))
    monkeypatch.setattr(window, "_operation_failed", lambda message, details: errors.append(message))

    class SaveDialog(QFileDialog):
        def exec(self) -> int:
            self.setOption(QFileDialog.Option.DontUseNativeDialog)
            self.selectFile(str(output.with_suffix("")))
            return QFileDialog.DialogCode.Accepted

    monkeypatch.setattr("pd_analyzer_gui.main_window.QFileDialog", SaveDialog)

    def wait_until_idle() -> None:
        deadline = monotonic() + 10
        while window._workers and monotonic() < deadline:
            app.processEvents()
            QTest.qWait(10)
        assert not window._workers
        assert not errors

    try:
        assert not window.export_sqlite_action.isEnabled()
        window.open_database_path(SAMPLE, (7.9, None))
        wait_until_idle()
        assert window.export_sqlite_action.isEnabled()
        window.end_edit.setText("00:02.400")
        for invalid in ("NaN", "3"):
            window.start_edit.setText(invalid)
            window.export_sqlite_action.trigger()
        assert len(warnings) == 2
        assert not output.exists()
        window.start_edit.setText("0:00:02.300")
        window.export_sqlite_action.trigger()
        wait_until_idle()
        assert list(output_dir.iterdir()) == [output]
        assert window.document.time_range == (7.9, None)
        window.open_database_path(output)
        wait_until_idle()
        assert window.document.curves.count == 21
        assert window.packet_model.rowCount() == 15
        assert not window.start_edit.text() and not window.end_edit.text()
        window.open_database_path(CSV_SAMPLE)
        wait_until_idle()
        assert not window.export_sqlite_action.isEnabled()
        assert window.export_action.isEnabled()
    finally:
        window.close()


def test_packet_page_copies_displayed_text() -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    window.packet_model.set_packets(load_capture(SAMPLE).analysis["packets"])
    window.tabs.setCurrentIndex(2)
    window.show()

    def click_copy_cell() -> None:
        menu = app.activePopupWidget()
        assert isinstance(menu, QMenu)
        action = menu.actions()[0]
        assert action.text() == "复制单元格"
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())

    try:
        window.search_edit.setText("EPR_Request")
        table = window.packet_table
        model = window.packet_proxy
        table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        assert model.rowCount() == 2
        flags = QItemSelectionModel.SelectionFlag
        table.selectionModel().setCurrentIndex(model.index(1, 0), flags.ClearAndSelect | flags.Rows)
        table.selectionModel().setCurrentIndex(model.index(0, 0), flags.Select | flags.Rows)
        table.setFocus()
        app.processEvents()
        QTest.keyClick(table, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
        expected = [
            "\t".join(model.index(row, col).data() for col in range(model.columnCount()))
            for row in range(2)
        ]
        assert app.clipboard().text() == "\n".join(expected)
        assert window.packet_detail._packet["time_s"] == float(model.index(0, 1).data())

        cell = model.index(1, 1)  # Right-click a different selected row and copy just its timestamp.
        table.scrollTo(cell)
        table.customContextMenuRequested.emit(table.visualRect(cell).center())
        click_copy_cell()
        assert app.clipboard().text() == cell.data()
        assert len(table.selectionModel().selectedRows()) == 2

        tree = window.packet_detail.tree
        item = tree.topLevelItem(0).child(0)
        tree.setCurrentItem(item, 1)
        tree.setFocus()
        QTest.keyClick(tree, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
        assert app.clipboard().text() == item.text(0) + "\t" + item.text(1)
        value = tree.indexFromItem(item, 1)
        tree.customContextMenuRequested.emit(tree.visualRect(value).center())
        click_copy_cell()
        assert app.clipboard().text() == item.text(1)

        raw = window.packet_detail.raw_text
        raw.setFocus()
        raw.selectAll()
        QTest.keyClick(raw, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
        assert app.clipboard().text() == raw.toPlainText()
    finally:
        window.close()


def test_displayed_packet_time_can_select_an_exact_instant(tmp_path: Path) -> None:
    source = tmp_path / "precise.sqlite"
    with closing(sqlite3.connect(source)) as db, db:
        db.executescript("""
            create table pd_table(Time real, Vbus real, Ibus real, Raw blob);
            insert into pd_table values(2.123456789, 5, 0, x'00');
        """)
    model = PacketTableModel()
    model.set_packets(load_capture(source).analysis["packets"])
    bound = core.parse_time_value(model.index(0, 1).data())
    output = tmp_path / (core.stem_with_time_range(source.stem, (bound, bound)) + ".sqlite")
    export_sqlite_clip(source, output, (bound, bound))
    assert "2p123456789" in output.name
    assert load_capture(output).analysis["packets"][0]["time_s"] == 2.123456789

