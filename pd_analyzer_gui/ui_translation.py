"""Chinese translations for Qt built-in widgets and the pyqtgraph plot menus.

pyqtgraph resolves every context-menu / export-dialog string through
``QCoreApplication.translate`` while the widgets are being built, so a
translator installed before the main window is created localizes them.
The catalog keys must match the pyqtgraph source strings exactly
(written against pyqtgraph 0.13/0.14); unmatched strings simply stay
English, they are never blanked.
"""

from __future__ import annotations

from pathlib import Path

import PySide6
from PySide6.QtCore import QCoreApplication, QLibraryInfo, QTranslator

_AXIS_HTML = "<html><head/><body><p>{}</p></body></html>"

PYQTGRAPH_ZH: dict[str, dict[str, str]] = {
    # ViewBox context menu (ViewBoxMenu.py)
    "ViewBox": {
        "ViewBox options": "视图选项",
        "View All": "显示全部",
        "axis": "轴",  # composed as "X 轴" / "Y 轴"
        "Mouse Mode": "鼠标模式",
        "3 button": "三键（左键平移）",
        "1 button": "单键（左键框选缩放）",
    },
    # PlotItem context-menu entries (PlotItem.py)
    "PlotItem": {
        "Plot Options": "绘图选项",
        "Transforms": "变换",
        "Downsample": "降采样",
        "Average": "平均",
        "Alpha": "透明度",
        "Grid": "网格",
        "Points": "数据点",
    },
    # Scene right-click menu (GraphicsScene.py)
    "GraphicsScene": {
        "Export...": "导出…",
    },
    # Export-dialog format names and option titles (exportDialog.py, exporters/*)
    "Exporter": {
        "Image File (PNG, TIF, JPG, ...)": "图像文件（PNG、TIF、JPG 等）",
        "Scalable Vector Graphics (SVG)": "矢量图（SVG）",
        "CSV of original plot data": "原始曲线数据（CSV）",
        "HDF5 Export: plot (x,y)": "HDF5 导出：曲线 (x,y)",
        "Matplotlib Window": "Matplotlib 窗口",
        "Printer": "打印机",
        "width": "宽度",
        "height": "高度",
        "antialias": "抗锯齿",
        "background": "背景色",
        "invertValue": "反转明暗",
        "scaling stroke": "线宽随缩放",
        "separator": "分隔符",
        "precision": "数值精度",
        "columnMode": "列组织方式",
        "Name": "数据集名称",
    },
    # Qt Designer templates share the "Form" context: the axis control panel
    # (axisCtrlTemplate), plot options panel (plotConfigTemplate) and the
    # export dialog (exportDialogTemplate).
    "Form": {
        # axis control panel
        "Link Axis:": "联动轴：",
        "Auto": "自动",
        "Manual": "手动",
        "Invert Axis": "反转轴向",
        "Mouse Enabled": "启用鼠标操作",
        "Visible Data Only": "仅按可见数据",
        "Auto Pan Only": "仅自动平移",
        _AXIS_HTML.format(
            "Links this axis with another view. When linked, both views will "
            "display the same data range."
        ): "将该轴与另一个视图联动；联动后两个视图显示相同的数据范围。",
        _AXIS_HTML.format(
            "Percent of data to be visible when auto-scaling. It may be useful "
            "to decrease this value for data with spiky noise."
        ): "自动缩放时保留可见的数据百分比；数据尖峰噪声较多时可适当调低。",
        _AXIS_HTML.format(
            "Automatically resize this axis whenever the displayed data is changed."
        ): "显示数据变化时自动调整该轴范围。",
        _AXIS_HTML.format(
            "Set the range for this axis manually. This disables automatic scaling. "
        ): "手动设置该轴范围（停用自动缩放）。",
        _AXIS_HTML.format(
            "Minimum value to display for this axis."
        ): "该轴显示的最小值。",
        _AXIS_HTML.format(
            "Maximum value to display for this axis."
        ): "该轴显示的最大值。",
        _AXIS_HTML.format(
            "Inverts the display of this axis. (+y points downward instead of upward)"
        ): "反转该轴方向（+y 改为向下）。",
        _AXIS_HTML.format(
            "Enables mouse interaction (panning, scaling) for this axis."
        ): "允许鼠标对该轴平移、缩放。",
        _AXIS_HTML.format(
            "When checked, the axis will only auto-scale to data that is visible "
            "along the orthogonal axis."
        ): "勾选后，该轴只按另一轴可见范围内的数据自动缩放。",
        _AXIS_HTML.format(
            "When checked, the axis will automatically pan to center on the "
            "current data, but the scale along this axis will not change."
        ): "勾选后，该轴自动平移居中到当前数据，但不改变缩放比例。",
        # plot options panel
        "Average": "平均",
        "Display averages of the curves displayed in this plot. The parameter "
        "list allows you to choose parameters to average over (if any are "
        "available).": "显示图中曲线的平均值；如有可选参数，可在参数列表中选择参与平均的项。",
        "Clip to View": "只绘制可见区域",
        "Plot only the portion of each curve that is visible. This assumes X "
        "values are uniformly spaced.": "只绘制每条曲线可见的部分（要求 X 值均匀分布）。",
        "Max Traces:": "最多曲线数：",
        "If multiple curves are displayed in this plot, check this box to limit "
        "the number of traces that are displayed.": "图中有多条曲线时，勾选以限制同时显示的曲线数量。",
        'If multiple curves are displayed in this plot, check "Max Traces" and '
        "set this value to limit the number of traces that are "
        "displayed.": "图中有多条曲线时，勾选“最多曲线数”并设置该值以限制显示数量。",
        "Forget hidden traces": "丢弃隐藏曲线",
        "If MaxTraces is checked, remove curves from memory after they are "
        "hidden (saves memory, but traces can not be "
        "un-hidden).": "勾选“最多曲线数”后，被隐藏的曲线同时从内存移除（省内存，但无法恢复显示）。",
        "Downsample": "降采样",
        "Peak": "峰值",
        "Downsample by drawing a saw wave that follows the min and max of the "
        "original data. This method produces the best visual representation of "
        "the data but is slower.": "以跟随原始数据最小/最大值的锯齿波降采样；显示效果最好但较慢。",
        "Mean": "均值",
        "Downsample by taking the mean of N samples.": "取每 N 个采样的均值降采样。",
        "Subsample": "抽点",
        "Downsample by taking the first of N samples. This method is fastest "
        "and least accurate.": "每 N 个采样取第一个；速度最快但精度最低。",
        "Automatically downsample data based on the visible range. This assumes "
        "X values are uniformly spaced.": "根据可见范围自动降采样（要求 X 值均匀分布）。",
        "Downsample data before plotting. (plot every Nth sample)": "绘图前先降采样（每 N 个采样绘制 1 个）。",
        "x": "倍",
        "Log X": "X 对数坐标",
        "Log Y": "Y 对数坐标",
        "dy/dx": "导数 dy/dx",
        "Y vs. Y'": "相图 Y-Y'",
        "Power Spectrum (FFT)": "功率谱（FFT）",
        "Subtract Mean": "减去均值",
        "Points": "数据点",
        "Show X Grid": "显示 X 网格",
        "Show Y Grid": "显示 Y 网格",
        "Opacity": "不透明度",
        "Alpha": "透明度",
        # export dialog
        "Export": "导出",
        "Item to export:": "导出对象：",
        "Export format": "导出格式",
        "Export options": "导出选项",
        "Copy": "复制",
        "Close": "关闭",
    },
}


class MappingTranslator(QTranslator):
    """Qt translator that serves an in-memory {context: {source: text}} catalog."""

    def __init__(self, catalog: dict[str, dict[str, str]], parent=None) -> None:
        super().__init__(parent)
        self._catalog = catalog

    def isEmpty(self) -> bool:
        # Qt refuses to install a translator that reports itself empty.
        return not self._catalog

    def translate(
        self,
        context: str,
        source_text: str,
        disambiguation: str | None = None,
        n: int = -1,
    ) -> str | None:
        # None (never "") lets Qt fall through to other translators / the source.
        return self._catalog.get(context, {}).get(source_text) or None


def install_chinese_ui(app: QCoreApplication) -> list[QTranslator]:
    """Install Chinese UI translations; call once, before creating windows.

    Loads the bundled qtbase catalog (standard widget menus, dialog buttons)
    and the pyqtgraph catalog above. Translators are parented to *app*.
    """
    if getattr(app, "_pd_chinese_ui_installed", False):
        return []
    installed: list[QTranslator] = []
    qt_translator = QTranslator(app)
    candidates = (
        QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath),
        # frozen builds keep the catalogs next to the bundled PySide6 package
        str(Path(PySide6.__file__).resolve().parent / "translations"),
    )
    for directory in candidates:
        if qt_translator.load("qtbase_zh_CN", directory):
            if app.installTranslator(qt_translator):
                installed.append(qt_translator)
            break
    menu_translator = MappingTranslator(PYQTGRAPH_ZH, app)
    if app.installTranslator(menu_translator):
        installed.append(menu_translator)
    app._pd_chinese_ui_installed = True
    return installed
