from __future__ import annotations

import bisect
from argparse import ArgumentTypeError
from collections.abc import Callable
from pathlib import Path

import numpy as np
from PySide6.QtCore import QItemSelectionModel, QModelIndex, QSettings, QThreadPool, Qt, QUrl
from PySide6.QtGui import QAction, QCloseEvent, QDesktopServices, QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

import parse_pd_sqlite as core

from . import __version__
from .localization import message_label
from .models import PACKET_ROLE, PacketFilterProxyModel, PacketTableModel
from .services import (
    CaptureDocument,
    build_chinese_findings,
    export_capture,
    export_sqlite_clip,
    load_capture,
)
from .widgets import PacketDetailWidget, WaveformWidget, enable_row_copy
from .workers import FunctionWorker


class SummaryCard(QFrame):
    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("summaryCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        title_label = QLabel(title)
        title_label.setObjectName("cardTitle")
        self.value_label = QLabel("-")
        self.value_label.setObjectName("cardValue")
        self.value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(title_label)
        layout.addWidget(self.value_label)

    def set_value(self, value: str) -> None:
        self.value_label.setText(value)


class MainWindow(QMainWindow):
    def __init__(self, initial_path: Path | None = None) -> None:
        super().__init__()
        self.setWindowTitle("PD Analyzer - USB-PD 中文分析器")
        self.resize(1440, 900)
        self.setAcceptDrops(True)
        self.settings = QSettings("PD Analyzer", "PD Analyzer GUI")
        self.thread_pool = QThreadPool.globalInstance()
        self._workers: set[FunctionWorker] = set()
        self.document: CaptureDocument | None = None
        self._initial_path = initial_path

        self.packet_model = PacketTableModel(self)
        self.packet_proxy = PacketFilterProxyModel(self)
        self.packet_proxy.setSourceModel(self.packet_model)

        self._create_actions()
        self._create_menu()
        self._create_toolbar()
        self._create_central_ui()
        self._create_statusbar()
        self._apply_style()
        self._rebuild_recent_menu()

        if initial_path is not None:
            self.open_database_path(initial_path)

    def _create_actions(self) -> None:
        self.open_action = QAction("打开抓包文件…", self)
        self.open_action.setShortcut("Ctrl+O")
        self.open_action.triggered.connect(self.choose_database)

        self.reload_action = QAction("重新加载", self)
        self.reload_action.setShortcut("F5")
        self.reload_action.setEnabled(False)
        self.reload_action.triggered.connect(self.reload_current)

        self.export_action = QAction("导出完整分析…", self)
        self.export_action.setShortcut("Ctrl+E")
        self.export_action.setEnabled(False)
        self.export_action.triggered.connect(self.choose_export_directory)

        self.export_sqlite_action = QAction("导出区间 SQLite…", self)
        self.export_sqlite_action.setToolTip(
            "按填写的起止时间保存一个 SQLite 抓包，留空的一端取文件边界"
        )
        self.export_sqlite_action.setEnabled(False)
        self.export_sqlite_action.triggered.connect(self.choose_sqlite_export)

        self.export_image_action = QAction("保存当前波形截图…", self)
        self.export_image_action.setEnabled(False)
        self.export_image_action.triggered.connect(self.save_waveform_image)

        self.open_folder_action = QAction("在资源管理器中显示抓包", self)
        self.open_folder_action.setEnabled(False)
        self.open_folder_action.triggered.connect(self.open_capture_folder)

        self.quit_action = QAction("退出", self)
        self.quit_action.setShortcut("Ctrl+Q")
        self.quit_action.triggered.connect(self.close)

        self.about_action = QAction("关于 PD Analyzer", self)
        self.about_action.triggered.connect(self.show_about)

    def _create_menu(self) -> None:
        file_menu = self.menuBar().addMenu("文件(&F)")
        file_menu.addAction(self.open_action)
        self.recent_menu = QMenu("最近打开", self)
        file_menu.addMenu(self.recent_menu)
        file_menu.addAction(self.reload_action)
        file_menu.addSeparator()
        file_menu.addAction(self.export_sqlite_action)
        file_menu.addAction(self.export_action)
        file_menu.addAction(self.export_image_action)
        file_menu.addAction(self.open_folder_action)
        file_menu.addSeparator()
        file_menu.addAction(self.quit_action)

        view_menu = self.menuBar().addMenu("视图(&V)")
        reset_action = QAction("波形显示全部", self)
        reset_action.setShortcut("Ctrl+0")
        reset_action.triggered.connect(lambda: self.waveform.reset_view())
        view_menu.addAction(reset_action)

        help_menu = self.menuBar().addMenu("帮助(&H)")
        help_menu.addAction(self.about_action)

    def _create_toolbar(self) -> None:
        toolbar = QToolBar("主工具栏", self)
        toolbar.setMovable(False)
        self.addToolBar(toolbar)
        toolbar.addAction(self.open_action)
        toolbar.addAction(self.reload_action)
        toolbar.addSeparator()

        toolbar.addWidget(QLabel(" 时间范围："))
        self.start_edit = QLineEdit()
        self.start_edit.setPlaceholderText("开始，例如 0:02.5")
        self.start_edit.setMaximumWidth(150)
        self.end_edit = QLineEdit()
        self.end_edit.setPlaceholderText("结束，例如 8.0")
        self.end_edit.setMaximumWidth(150)
        self.apply_range_button = QPushButton("应用")
        self.apply_range_button.clicked.connect(self.apply_time_range)
        self.clear_range_button = QPushButton("全量")
        self.clear_range_button.clicked.connect(self.clear_time_range)
        toolbar.addWidget(self.start_edit)
        toolbar.addWidget(QLabel(" 至 "))
        toolbar.addWidget(self.end_edit)
        toolbar.addWidget(self.apply_range_button)
        toolbar.addWidget(self.clear_range_button)
        toolbar.addAction(self.export_sqlite_action)
        toolbar.addSeparator()
        toolbar.addAction(self.export_action)

    def _create_central_ui(self) -> None:
        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)
        self._create_overview_tab()

        self.waveform = WaveformWidget()
        self.waveform.time_selected.connect(self.select_nearest_packet)
        self.tabs.addTab(self.waveform, "波形分析")

        self._create_packet_tab()

    def _create_overview_tab(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(18, 18, 18, 18)
        self.file_label = QLabel("打开一个 SQLite 抓包文件，或将文件拖放到窗口中。")
        self.file_label.setObjectName("fileTitle")
        self.file_label.setWordWrap(True)
        layout.addWidget(self.file_label)

        cards_layout = QGridLayout()
        card_names = [
            ("packets", "协议包"),
            ("samples", "曲线采样"),
            ("duration", "抓包时长"),
            ("vbus", "VBUS 范围"),
            ("ibus", "IBUS 范围"),
            ("power", "峰值功率"),
        ]
        self.cards: dict[str, SummaryCard] = {}
        for index, (key, title) in enumerate(card_names):
            card = SummaryCard(title)
            self.cards[key] = card
            cards_layout.addWidget(card, index // 3, index % 3)
        layout.addLayout(cards_layout)

        content_splitter = QSplitter(Qt.Orientation.Horizontal)
        message_panel = QWidget()
        message_layout = QVBoxLayout(message_panel)
        message_layout.setContentsMargins(0, 8, 8, 0)
        message_layout.addWidget(QLabel("消息类型统计"))
        self.message_table = QTableWidget(0, 2)
        self.message_table.setHorizontalHeaderLabels(["消息", "数量"])
        self.message_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.message_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.message_table.verticalHeader().setVisible(False)
        self.message_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.message_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        message_layout.addWidget(self.message_table)
        content_splitter.addWidget(message_panel)

        findings_panel = QWidget()
        findings_layout = QVBoxLayout(findings_panel)
        findings_layout.setContentsMargins(8, 8, 0, 0)
        findings_layout.addWidget(QLabel("中文分析结论"))
        self.findings_list = QListWidget()
        self.findings_list.setWordWrap(True)
        findings_layout.addWidget(self.findings_list)
        content_splitter.addWidget(findings_panel)
        content_splitter.setSizes([520, 820])
        layout.addWidget(content_splitter, 1)
        self.tabs.addTab(page, "概览")

    def _create_packet_tab(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 10, 10, 10)

        filter_layout = QHBoxLayout()
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索消息名、中文摘要、时间或十六进制…")
        self.search_edit.textChanged.connect(self._filter_query_changed)
        self.class_combo = QComboBox()
        self.class_combo.addItem("全部类别", "all")
        self.class_combo.addItem("控制消息", "control")
        self.class_combo.addItem("数据消息", "data")
        self.class_combo.addItem("扩展消息", "extended")
        self.class_combo.currentIndexChanged.connect(self._filter_class_changed)
        self.hide_goodcrc = QCheckBox("隐藏 GoodCRC")
        self.hide_goodcrc.setChecked(True)
        self.hide_goodcrc.toggled.connect(self._filter_goodcrc_changed)
        self.filtered_count_label = QLabel("0 / 0 个包")
        filter_layout.addWidget(self.search_edit, 1)
        filter_layout.addWidget(self.class_combo)
        filter_layout.addWidget(self.hide_goodcrc)
        filter_layout.addWidget(self.filtered_count_label)
        layout.addLayout(filter_layout)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.packet_table = QTableView()
        self.packet_table.setModel(self.packet_proxy)
        self.packet_table.setSortingEnabled(True)
        self.packet_table.setAlternatingRowColors(True)
        enable_row_copy(self.packet_table)
        self.packet_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.packet_table.setWordWrap(False)
        self.packet_table.verticalHeader().setVisible(False)
        self.packet_table.horizontalHeader().setStretchLastSection(False)
        self.packet_table.horizontalHeader().setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        for column, width in enumerate([58, 95, 90, 82, 82, 110, 260, 360, 120]):
            self.packet_table.setColumnWidth(column, width)
        self.packet_table.sortByColumn(1, Qt.SortOrder.AscendingOrder)
        self.packet_table.selectionModel().currentRowChanged.connect(self._packet_current_changed)
        self.packet_table.doubleClicked.connect(self._packet_double_clicked)
        splitter.addWidget(self.packet_table)

        self.packet_detail = PacketDetailWidget()
        self.packet_detail.locate_requested.connect(self.locate_time)
        splitter.addWidget(self.packet_detail)
        splitter.setSizes([850, 560])
        layout.addWidget(splitter, 1)
        self.tabs.addTab(page, "协议包")

        self.packet_proxy.set_hide_goodcrc(True)

    def _create_statusbar(self) -> None:
        status = QStatusBar()
        self.setStatusBar(status)
        self.status_label = QLabel("就绪")
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setFixedWidth(180)
        self.progress.hide()
        status.addWidget(self.status_label, 1)
        status.addPermanentWidget(self.progress)

    def _apply_style(self) -> None:
        self.setStyleSheet(
            """
            QMainWindow, QWidget { background: #111822; color: #dce6f3; }
            QMenuBar, QMenu, QToolBar { background: #172231; color: #dce6f3; }
            QToolBar { border-bottom: 1px solid #2a3b51; spacing: 6px; padding: 5px; }
            QTabWidget::pane { border: 1px solid #2b3b50; }
            QTabBar::tab { background: #172231; padding: 9px 20px; }
            QTabBar::tab:selected { background: #24507a; }
            QLineEdit, QComboBox, QPlainTextEdit, QTreeWidget, QListWidget, QTableView,
            QTableWidget { background: #0d141d; border: 1px solid #2b3b50; color: #dce6f3; }
            QAbstractItemView { alternate-background-color: #141f2b;
                                selection-background-color: #2779ad; selection-color: #ffffff; }
            QLineEdit, QComboBox { min-height: 28px; padding: 2px 6px; }
            QPushButton { background: #245b88; border: 1px solid #3979aa; border-radius: 3px;
                          padding: 5px 12px; color: white; }
            QPushButton:hover { background: #2d6d9f; }
            QPushButton:disabled { background: #26313d; color: #788697; border-color: #344252; }
            QHeaderView::section { background: #1b2a3a; color: #dce6f3; padding: 6px;
                                   border: 0; border-right: 1px solid #304156; }
            QFrame#summaryCard { background: #172231; border: 1px solid #2d4158; border-radius: 6px; }
            QLabel#cardTitle { color: #93a8bd; }
            QLabel#cardValue { font-size: 20px; font-weight: 600; color: #f3f7fb; }
            QLabel#fileTitle { font-size: 18px; font-weight: 600; padding-bottom: 6px; }
            QLabel#detailTitle { font-weight: 600; }
            QSplitter::handle { background: #2a3b51; }
            QProgressBar { border: 1px solid #39506b; border-radius: 3px; text-align: center; }
            QProgressBar::chunk { background: #358ac2; }
            """
        )

    def choose_database(self) -> None:
        last_dir = str(self.settings.value("lastDirectory", str(Path.cwd())))
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "打开抓包文件（SQLite / CSV 曲线）",
            last_dir,
            "支持的抓包 (*.sqlite *.db *.sqlite3 *.csv);;"
            "SQLite 抓包 (*.sqlite *.db *.sqlite3);;"
            "功率计曲线 CSV (*.csv);;"
            "所有文件 (*.*)",
        )
        if filename:
            self.open_database_path(Path(filename))

    def open_database_path(
        self,
        path: Path,
        time_range: core.TimeRange | None = None,
    ) -> None:
        path = path.expanduser().resolve()
        self._start_worker(
            FunctionWorker(load_capture, path, time_range),
            self._load_succeeded,
            f"正在只读加载 {path.name}…",
        )

    def _start_worker(
        self, worker: FunctionWorker, succeeded: Callable[[object], None], message: str
    ) -> None:
        self._set_busy(True, message)
        worker.signals.succeeded.connect(succeeded)
        worker.signals.failed.connect(self._operation_failed)
        worker.signals.finished.connect(lambda current=worker: self._worker_finished(current))
        self._workers.add(worker)
        self.thread_pool.start(worker)

    def reload_current(self) -> None:
        if self.document is not None:
            self.open_database_path(self.document.path, self.document.time_range)

    def _load_succeeded(self, result: object) -> None:
        if not isinstance(result, CaptureDocument):
            self._operation_failed("后台任务返回了未知结果。", "")
            return
        self.document = result
        start, end = result.time_range or (None, None)
        self.start_edit.setText("" if start is None else str(start))
        self.end_edit.setText("" if end is None else str(end))
        self.packet_model.set_packets(result.analysis.get("packets") or [])
        self.packet_detail.set_packet(None)
        self.waveform.set_document(result)
        self._update_overview(result)
        self._update_filter_count()
        self._set_busy(bool(self._workers))
        self.export_image_action.setEnabled(True)
        self.open_folder_action.setEnabled(True)
        self.setWindowTitle(f"{result.path.name} - PD Analyzer")
        self.status_label.setText(
            f"已加载 {result.path} · {len(result.analysis.get('packets') or []):,} 个包 · "
            f"{result.curves.count:,} 个采样"
        )
        self.settings.setValue("lastDirectory", str(result.path.parent))
        self._remember_recent(result.path)
        self.tabs.setCurrentIndex(0)

    @staticmethod
    def _format_range(stats: object, unit: str) -> str:
        if not isinstance(stats, dict) or stats.get("min") is None:
            return "-"
        return f"{core.format_num(stats['min'])}–{core.format_num(stats['max'])} {unit}"

    def _update_overview(self, document: CaptureDocument) -> None:
        analysis = document.analysis
        capture = analysis.get("capture_summary") or {}
        chart = analysis.get("chart_summary") or {}
        is_csv = document.schema.kind == "csv"
        if is_csv:
            source = analysis.get("source") or {}
            detail = f"功率计曲线 CSV · {len(source.get('columns') or [])} 列"
            if source.get("skipped_rows"):
                detail += f" · 跳过 {source['skipped_rows']} 行"
        else:
            detail = f"SQLite 完整性：{document.schema.quick_check}"
        self.file_label.setText(f"{document.path.name}\n{document.path} · {detail}")
        self.cards["packets"].set_value(
            "无（CSV）" if is_csv else f"{capture.get('packet_count', 0):,}"
        )
        self.cards["samples"].set_value(f"{document.curves.count:,}")
        if document.curves.count:
            duration = float(document.curves.time_s[-1] - document.curves.time_s[0])
            self.cards["duration"].set_value(f"{duration:.3f} 秒")
        else:
            self.cards["duration"].set_value("-")
        self.cards["vbus"].set_value(self._format_range(chart.get("vbus_v"), "V"))
        self.cards["ibus"].set_value(self._format_range(chart.get("ibus_a"), "A"))
        power_values = document.curves.power_w
        finite_power = power_values[np.isfinite(power_values)] if power_values.size else power_values
        if finite_power.size:
            self.cards["power"].set_value(f"{float(finite_power.max()):.3g} W")
        else:
            self.cards["power"].set_value("-")

        counts = capture.get("pd_message_counts") or {}
        self.message_table.setRowCount(len(counts))
        for row, (name, count) in enumerate(counts.items()):
            self.message_table.setItem(row, 0, QTableWidgetItem(message_label(name)))
            count_item = QTableWidgetItem(str(count))
            count_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.message_table.setItem(row, 1, count_item)
        self.findings_list.clear()
        self.findings_list.addItems(build_chinese_findings(document))

    def _set_busy(self, busy: bool, message: str | None = None) -> None:
        self.progress.setVisible(busy)
        self.open_action.setEnabled(not busy)
        self.recent_menu.setEnabled(not busy)
        self.setAcceptDrops(not busy)
        ready = not busy and self.document is not None
        self.reload_action.setEnabled(ready)
        self.export_action.setEnabled(ready)
        self.export_sqlite_action.setEnabled(ready and self.document.schema.kind == "sqlite")
        for widget in (
            self.start_edit, self.end_edit, self.apply_range_button, self.clear_range_button
        ):
            widget.setEnabled(not busy)
        if message:
            self.status_label.setText(message)

    def _worker_finished(self, worker: FunctionWorker) -> None:
        self._workers.discard(worker)
        if not self._workers:
            self._set_busy(False)

    def _operation_failed(self, message: str, details: str) -> None:
        self.status_label.setText("操作失败")
        dialog = QMessageBox(self)
        dialog.setIcon(QMessageBox.Icon.Critical)
        dialog.setWindowTitle("PD Analyzer 操作失败")
        dialog.setText(message or "发生未知错误。")
        if details:
            dialog.setDetailedText(details)
        dialog.exec()

    def _entered_time_range(self) -> core.TimeRange | None:
        start_text, end_text = self.start_edit.text().strip(), self.end_edit.text().strip()
        try:
            start = core.parse_time_value(start_text) if start_text else None
            end = core.parse_time_value(end_text) if end_text else None
            return core.normalize_time_range(start, end)
        except (ArgumentTypeError, OverflowError) as exc:
            raise ValueError("请输入有限秒数（如 2.350）、MM:SS.sss 或 HH:MM:SS.sss。") from exc
        except ValueError as exc:
            raise ValueError("开始时间不能大于结束时间。") from exc

    def apply_time_range(self) -> None:
        if self.document is None:
            QMessageBox.information(self, "尚未加载", "请先打开一个抓包文件。")
            return
        try:
            time_range = self._entered_time_range()
        except ValueError as exc:
            QMessageBox.warning(self, "时间格式错误", str(exc))
            return
        self.open_database_path(self.document.path, time_range)

    def clear_time_range(self) -> None:
        self.start_edit.clear()
        self.end_edit.clear()
        if self.document is not None:
            self.open_database_path(self.document.path, None)

    def choose_sqlite_export(self) -> None:
        if self.document is None or self.document.schema.kind != "sqlite":
            return
        try:
            time_range = self._entered_time_range()
        except ValueError as exc:
            QMessageBox.warning(self, "时间格式错误", str(exc))
            return
        source = self.document.path
        stem = core.stem_with_time_range(source.stem, time_range)
        dialog = QFileDialog(
            self, "导出区间 SQLite", str(source.parent), "SQLite 抓包 (*.sqlite)"
        )
        dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
        dialog.setDefaultSuffix("sqlite")
        dialog.selectFile(f"{stem}.clip.sqlite")
        if dialog.exec():
            destination = Path(dialog.selectedFiles()[0])
            self._start_worker(
                FunctionWorker(export_sqlite_clip, source, destination, time_range),
                self._export_succeeded,
                "正在写入 SQLite 抓包…",
            )
        dialog.deleteLater()

    def choose_export_directory(self) -> None:
        if self.document is None:
            return
        initial = str(self.settings.value("exportDirectory", str(self.document.path.parent / "parsed")))
        directory = QFileDialog.getExistingDirectory(self, "选择分析结果保存目录", initial)
        if not directory:
            return
        out_dir = Path(directory)
        self.settings.setValue("exportDirectory", str(out_dir))
        self._start_worker(
            FunctionWorker(export_capture, self.document.path, out_dir, self.document.time_range),
            self._export_succeeded,
            "正在生成 Markdown、JSON 和曲线导出…",
        )

    def _export_succeeded(self, result: object) -> None:
        if isinstance(result, Path):
            result = [result]
        paths = result if isinstance(result, list) else []
        self.status_label.setText(f"已导出 {len(paths)} 个文件")
        QMessageBox.information(
            self,
            "导出完成",
            "已生成：\n" + "\n".join(str(path) for path in paths),
        )

    def save_waveform_image(self) -> None:
        if self.document is None:
            return
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "保存波形截图",
            str(self.document.path.with_suffix(".waveform.png")),
            "PNG 图像 (*.png)",
        )
        if filename:
            if self.waveform.save_image(filename):
                self.status_label.setText(f"波形截图已保存：{filename}")
            else:
                QMessageBox.warning(self, "保存失败", "无法保存波形截图。")

    def open_capture_folder(self) -> None:
        if self.document is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.document.path.parent)))

    def _packet_current_changed(self, current: QModelIndex) -> None:
        packet = current.data(PACKET_ROLE)
        self.packet_detail.set_packet(packet)
        if packet:
            self.waveform.set_cursor(float(packet.get("time_s") or 0.0))

    def _packet_double_clicked(self, index: QModelIndex) -> None:
        packet = index.data(PACKET_ROLE)
        if packet:
            self.locate_time(float(packet.get("time_s") or 0.0))

    def locate_time(self, time_s: float) -> None:
        self.tabs.setCurrentWidget(self.waveform)
        self.waveform.focus_time(time_s)
        self.status_label.setText(f"已定位到 {time_s:.6f} 秒")

    def select_nearest_packet(self, time_s: float) -> None:
        if self.document is None:
            return
        packets = self.document.analysis.get("packets") or []
        if not packets:
            return
        times = [float(packet.get("time_s") or 0.0) for packet in packets]
        position = bisect.bisect_left(times, time_s)
        candidates = [index for index in (position - 1, position) if 0 <= index < len(times)]
        source_row = min(candidates, key=lambda index: abs(times[index] - time_s))
        source_index = self.packet_model.index(source_row, 0)
        proxy_index = self.packet_proxy.mapFromSource(source_index)
        if proxy_index.isValid():
            self.packet_table.selectionModel().setCurrentIndex(
                proxy_index,
                QItemSelectionModel.SelectionFlag.ClearAndSelect
                | QItemSelectionModel.SelectionFlag.Rows,
            )
            self.packet_table.scrollTo(proxy_index, QAbstractItemView.ScrollHint.PositionAtCenter)
        self.status_label.setText(
            f"游标 {time_s:.6f} 秒 · 最近协议包 #{packets[source_row].get('index')} "
            f"@ {times[source_row]:.6f} 秒"
        )

    def _filter_query_changed(self, text: str) -> None:
        self.packet_proxy.set_query(text)
        self._update_filter_count()

    def _filter_class_changed(self) -> None:
        self.packet_proxy.set_message_class(str(self.class_combo.currentData()))
        self._update_filter_count()

    def _filter_goodcrc_changed(self, checked: bool) -> None:
        self.packet_proxy.set_hide_goodcrc(checked)
        self._update_filter_count()

    def _update_filter_count(self) -> None:
        self.filtered_count_label.setText(
            f"{self.packet_proxy.rowCount():,} / {self.packet_model.rowCount():,} 个包"
        )

    def _remember_recent(self, path: Path) -> None:
        recent = [str(value) for value in self.settings.value("recentFiles", [], list)]
        path_text = str(path)
        recent = [value for value in recent if value != path_text]
        recent.insert(0, path_text)
        self.settings.setValue("recentFiles", recent[:10])
        self._rebuild_recent_menu()

    def _rebuild_recent_menu(self) -> None:
        self.recent_menu.clear()
        recent = [str(value) for value in self.settings.value("recentFiles", [], list)]
        existing = [Path(value) for value in recent if Path(value).exists()]
        if not existing:
            empty_action = self.recent_menu.addAction("（无）")
            empty_action.setEnabled(False)
            return
        for path in existing:
            action = self.recent_menu.addAction(path.name)
            action.setToolTip(str(path))
            action.triggered.connect(lambda checked=False, current=path: self.open_database_path(current))
        self.recent_menu.addSeparator()
        clear_action = self.recent_menu.addAction("清除最近记录")
        clear_action.triggered.connect(self._clear_recent)

    def _clear_recent(self) -> None:
        self.settings.remove("recentFiles")
        self._rebuild_recent_menu()

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        urls = event.mimeData().urls()
        if any(url.isLocalFile() for url in urls):
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        for url in event.mimeData().urls():
            if url.isLocalFile():
                path = Path(url.toLocalFile())
                if path.is_file():
                    self.open_database_path(path)
                    event.acceptProposedAction()
                    return

    def show_about(self) -> None:
        QMessageBox.about(
            self,
            "关于 PD Analyzer",
            f"<h3>PD Analyzer {__version__}</h3>"
            "<p>USB-PD 抓包中文分析工具，支持 SQLite 抓包与功率计曲线 CSV。</p>"
            "<p>支持协议包、EPR 扩展分块、PDO/RDO、交互波形（含 D+/D−、温度）与多格式导出。</p>",
        )

    def closeEvent(self, event: QCloseEvent) -> None:
        self.settings.setValue("windowGeometry", self.saveGeometry())
        event.accept()
