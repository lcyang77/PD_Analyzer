from __future__ import annotations

from typing import Any

import numpy as np
import pyqtgraph as pg
from PySide6.QtCore import QModelIndex, QPoint, Qt, Signal
from PySide6.QtGui import QAction, QFont, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .localization import field_label, message_label, packet_summary_zh
from .services import CaptureDocument


def enable_row_copy(view: QAbstractItemView) -> None:
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
    view.setToolTip("Ctrl+C 复制所选行，右键可复制单个单元格")

    def row_position(index: QModelIndex) -> list[int]:
        # Sibling row numbers alone do not order fields from different tree branches.
        path = []
        while index.isValid():
            path.append(index.row())
            index = index.parent()
        return path[::-1]

    def copy_rows() -> None:
        rows = sorted(view.selectionModel().selectedRows(), key=row_position)
        if rows:
            columns = range(view.model().columnCount())
            lines = (
                "\t".join(str(row.siblingAtColumn(col).data() or "") for col in columns)
                for row in rows
            )
            QApplication.clipboard().setText("\n".join(lines))

    copy_action = QAction("复制所选行", view)
    copy_action.setShortcuts(QKeySequence.StandardKey.Copy)
    copy_action.setShortcutContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
    copy_action.triggered.connect(copy_rows)
    view.addAction(copy_action)

    menu = QMenu(view)
    cell_action = menu.addAction("复制单元格")
    cell_action.triggered.connect(lambda: QApplication.clipboard().setText(cell_action.data()))
    menu.addAction(copy_action)

    def show_menu(position: QPoint) -> None:
        index = view.indexAt(position)
        if not index.isValid():
            return
        if not view.selectionModel().isSelected(index):
            view.setCurrentIndex(index)
        cell_action.setData(str(index.data() or ""))
        menu.popup(view.viewport().mapToGlobal(position))

    view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
    view.customContextMenuRequested.connect(show_menu)


class PacketDetailWidget(QWidget):
    locate_requested = Signal(float)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._packet: dict[str, Any] | None = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        header_layout = QHBoxLayout()
        self.title = QLabel("请选择一个协议包")
        self.title.setObjectName("detailTitle")
        self.title.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        self.locate_button = QPushButton("在波形中定位")
        self.locate_button.setEnabled(False)
        self.locate_button.clicked.connect(self._emit_locate)
        header_layout.addWidget(self.title, 1)
        header_layout.addWidget(self.locate_button)
        layout.addLayout(header_layout)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["字段", "值"])
        enable_row_copy(self.tree)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.header().setStretchLastSection(True)
        self.raw_text = QPlainTextEdit()
        self.raw_text.setReadOnly(True)
        self.raw_text.setPlaceholderText("原始帧和 PD Payload")
        mono = QFont("Cascadia Mono")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.raw_text.setFont(mono)
        splitter.addWidget(self.tree)
        splitter.addWidget(self.raw_text)
        splitter.setSizes([460, 150])
        layout.addWidget(splitter, 1)

    def _emit_locate(self) -> None:
        if self._packet is not None:
            self.locate_requested.emit(float(self._packet.get("time_s") or 0.0))

    def set_packet(self, packet: dict[str, Any] | None) -> None:
        self._packet = packet
        self.tree.clear()
        self.raw_text.clear()
        self.locate_button.setEnabled(packet is not None)
        if packet is None:
            self.title.setText("请选择一个协议包")
            return
        pd = packet.get("pd") or {}
        self.title.setText(
            f"#{packet.get('index')} · {packet.get('time_s')} 秒 · "
            f"{message_label(pd.get('message_name'))} · {packet_summary_zh(packet)}"
        )
        for section in ("frame", "pd", "decoded"):
            value = packet.get(section)
            root = QTreeWidgetItem([field_label(section), ""])
            self.tree.addTopLevelItem(root)
            self._append_value(root, value)
            root.setExpanded(True)
        frame = packet.get("frame") or {}
        self.raw_text.setPlainText(
            "原始帧\n"
            + str(frame.get("raw_hex") or "-")
            + "\n\nPD Payload\n"
            + str(frame.get("payload_hex") or "-")
        )
        self.tree.resizeColumnToContents(0)

    def _append_value(self, parent: QTreeWidgetItem, value: Any) -> None:
        if isinstance(value, dict):
            for key, child_value in value.items():
                if isinstance(child_value, (dict, list)):
                    item = QTreeWidgetItem([field_label(str(key)), ""])
                    parent.addChild(item)
                    self._append_value(item, child_value)
                else:
                    item = QTreeWidgetItem(
                        [field_label(str(key)), self._format_value(str(key), child_value)]
                    )
                    parent.addChild(item)
        elif isinstance(value, list):
            for index, child_value in enumerate(value, start=1):
                item = QTreeWidgetItem([f"[{index}]", ""])
                parent.addChild(item)
                self._append_value(item, child_value)
        else:
            parent.setText(1, self._format_value("", value))

    @staticmethod
    def _format_value(key: str, value: Any) -> str:
        if isinstance(value, bool):
            return "是" if value else "否"
        if value is None:
            return "-"
        if key == "message_name":
            return message_label(str(value))
        return str(value)


class TimeAxisViewBox(pg.ViewBox):
    """ViewBox whose rectangle zoom follows the mouse-enabled axes.

    The stock implementation always rescales both axes; with the Y mouse
    disabled that would freeze the Y range on whatever the rubber band
    covered, so restrict the zoom to the time axis instead.
    """

    def showAxRect(self, ax: Any, **kwargs: Any) -> None:
        if self.state["mouseEnabled"][1]:
            super().showAxRect(ax, **kwargs)
            return
        ax = ax.normalized()
        self.setRange(xRange=(ax.left(), ax.right()), padding=0, **kwargs)
        self.sigRangeChangedManually.emit(self.state["mouseEnabled"])


class WaveformWidget(QWidget):
    time_selected = Signal(float)

    # (axis_label, unit, row_stretch, [(CurveData attribute, pen color, series name)])
    CHANNEL_ROWS: list[tuple[str, str, int, list[tuple[str, str, str]]]] = [
        ("VBUS", "V", 3, [("vbus_v", "#4da3ff", "VBUS")]),
        ("IBUS", "A", 3, [("ibus_a", "#72d6a5", "IBUS")]),
        ("功率", "W", 3, [("power_w", "#ffbf69", "功率")]),
        ("CC", "V", 2, [("cc1_v", "#c792ea", "CC1"), ("cc2_v", "#ff7f9f", "CC2")]),
        ("D+/D−", "V", 2, [("dp_v", "#4dd0e1", "D+"), ("dm_v", "#ffd166", "D−")]),
        ("温度", "°C", 2, [("temp_c", "#ff8a65", "温度")]),
    ]

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._document: CaptureDocument | None = None
        self._event_lines: list[pg.InfiniteLine] = []
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        top = QHBoxLayout()
        self.range_label = QLabel("尚未加载曲线")
        reset = QPushButton("显示全部")
        reset.clicked.connect(self.reset_view)
        top.addWidget(self.range_label, 1)
        top.addWidget(reset)
        layout.addLayout(top)

        pg.setConfigOptions(antialias=False, background="#101722", foreground="#d9e2ef")
        self.canvas = pg.GraphicsLayoutWidget()
        layout.addWidget(self.canvas, 1)

        self.plots: list[pg.PlotItem] = []
        self.plot_series: list[list[tuple[str, pg.PlotDataItem]]] = []
        self.cursors: list[pg.InfiniteLine] = []
        self._visible_plots: list[pg.PlotItem] = []
        for row, (label, unit, stretch, series) in enumerate(self.CHANNEL_ROWS):
            plot = pg.PlotItem(viewBox=TimeAxisViewBox())
            plot.showGrid(x=True, y=True, alpha=0.18)
            plot.setClipToView(True)
            plot.setDownsampling(auto=True, mode="peak")
            # Wheel/drag zoom and pan act on the time axis only; the Y range
            # keeps auto-fitting whatever data is visible in that window.
            plot.setMouseEnabled(x=True, y=False)
            plot.setAutoVisible(y=True)
            plot.setLabel("left", label, units=unit)
            plot.setLabel("bottom", "抓包相对时间", units="s")
            if len(series) > 1:
                plot.addLegend(offset=(10, 10))
            series_items: list[tuple[str, pg.PlotDataItem]] = []
            for attribute, color, name in series:
                curve = plot.plot(pen=pg.mkPen(color, width=1), name=name, connect="finite")
                curve.setClipToView(True)
                curve.setDownsampling(auto=True, method="peak")
                series_items.append((attribute, curve))
            cursor = pg.InfiniteLine(angle=90, movable=False, pen=pg.mkPen("#ffffff", width=1))
            cursor.hide()
            plot.addItem(cursor, ignoreBounds=True)
            self.canvas.addItem(plot, row=row, col=0)
            self.canvas.ci.layout.setRowStretchFactor(row, stretch)
            self.plots.append(plot)
            self.plot_series.append(series_items)
            self.cursors.append(cursor)

        self.plot_vbus = self.plots[0]
        self._apply_layout(self.plots[:4])
        self.canvas.scene().sigMouseClicked.connect(self._scene_clicked)

    MAX_PLOT_HEIGHT = 16777215  # QWIDGETSIZE_MAX

    def _apply_layout(self, visible: list[pg.PlotItem]) -> None:
        """Show the given rows and collapse the rest (all rows stay in the scene)."""
        self._visible_plots = [plot for plot in self.plots if plot in visible]
        first = self._visible_plots[0] if self._visible_plots else None
        last = self._visible_plots[-1] if self._visible_plots else None
        for plot in self.plots:
            shown = plot in self._visible_plots
            plot.setVisible(shown)
            plot.setMaximumHeight(self.MAX_PLOT_HEIGHT if shown else 0)
            plot.setXLink(first if shown and plot is not first else None)
            if shown:
                bottom_axis = plot.getAxis("bottom")
                bottom_axis.setStyle(showValues=plot is last)
                bottom_axis.showLabel(plot is last)

    def set_document(self, document: CaptureDocument) -> None:
        self._document = document
        curves = document.curves
        time_values = curves.time_s
        visible: list[pg.PlotItem] = []
        for plot, series_items in zip(self.plots, self.plot_series):
            has_data = False
            for attribute, curve in series_items:
                values = getattr(curves, attribute, None)
                if values is None or values.size == 0 or time_values.size == 0:
                    curve.setData([], [])
                    continue
                curve.setData(time_values, values)
                if bool(np.isfinite(values).any()):
                    has_data = True
            if has_data:
                visible.append(plot)
        if not visible:
            visible = self.plots[:4]
        self._apply_layout(visible)
        if curves.count:
            self.range_label.setText(
                f"{curves.count:,} 个采样点 · {curves.time_s[0]:.6g}–{curves.time_s[-1]:.6g} 秒"
            )
        else:
            self.range_label.setText("文件中没有可显示的曲线采样")
        self._set_event_lines(document.analysis.get("packets") or [])
        self.reset_view()

    def _set_event_lines(self, packets: list[dict[str, Any]]) -> None:
        for line in self._event_lines:
            self.plot_vbus.removeItem(line)
        self._event_lines.clear()
        colors = {
            "Accept": "#72d6a5",
            "PS_RDY": "#00d4aa",
            "Request": "#ffbf69",
            "EPR_Request": "#ffbf69",
            "Source_Capabilities": "#4da3ff",
            "EPR_Source_Capabilities": "#4da3ff",
            "Soft_Reset": "#ff6b6b",
            "Reject": "#ff6b6b",
        }
        for packet in packets:
            name = (packet.get("pd") or {}).get("message_name")
            if name not in colors:
                continue
            line = pg.InfiniteLine(
                pos=float(packet.get("time_s") or 0.0),
                angle=90,
                movable=False,
                pen=pg.mkPen(colors[name], width=1, style=Qt.PenStyle.DashLine),
            )
            line.setToolTip(f"#{packet.get('index')} {message_label(name)}")
            self.plot_vbus.addItem(line, ignoreBounds=True)
            self._event_lines.append(line)

    def _scene_clicked(self, event: Any) -> None:
        position = event.scenePos()
        for plot in self._visible_plots:
            if plot.sceneBoundingRect().contains(position):
                point = plot.vb.mapSceneToView(position)
                self.set_cursor(float(point.x()))
                self.time_selected.emit(float(point.x()))
                return

    def set_cursor(self, time_s: float) -> None:
        for cursor in self.cursors:
            cursor.setPos(time_s)
            cursor.show()

    def focus_time(self, time_s: float) -> None:
        self.set_cursor(time_s)
        if self._document is None or not self._document.curves.count:
            return
        duration = float(
            self._document.curves.time_s[-1] - self._document.curves.time_s[0]
        )
        half_width = max(0.05, min(2.0, duration * 0.08))
        anchor = self._visible_plots[0] if self._visible_plots else self.plot_vbus
        anchor.setXRange(time_s - half_width, time_s + half_width, padding=0)

    def reset_view(self) -> None:
        for plot in self.plots:
            plot.enableAutoRange(x=True, y=True)

    def save_image(self, path: str) -> bool:
        return self.grab().save(path, "PNG")

