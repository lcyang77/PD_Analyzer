from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="启动 PD Analyzer 中文桌面应用。")
    parser.add_argument(
        "capture",
        nargs="?",
        type=Path,
        help="启动后自动打开的抓包文件（SQLite 抓包或功率计曲线 CSV）",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    os.environ.setdefault("PYQTGRAPH_QT_LIB", "PySide6")
    from PySide6.QtGui import QFont
    from PySide6.QtWidgets import QApplication

    from .main_window import MainWindow
    from .ui_translation import install_chinese_ui

    args = parse_args(list(sys.argv[1:] if argv is None else argv))
    app = QApplication(sys.argv[:1])
    app.setApplicationName("PD Analyzer")
    app.setOrganizationName("PD Analyzer")
    app.setStyle("Fusion")
    app.setFont(QFont("Microsoft YaHei UI", 10))
    install_chinese_ui(app)  # before MainWindow: menu texts resolve at build time
    window = MainWindow(args.capture)
    geometry = window.settings.value("windowGeometry")
    if geometry:
        window.restoreGeometry(geometry)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

