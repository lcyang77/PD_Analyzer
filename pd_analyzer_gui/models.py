from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor

from .localization import message_label, packet_summary_zh


SORT_ROLE = int(Qt.ItemDataRole.UserRole) + 1
PACKET_ROLE = int(Qt.ItemDataRole.UserRole) + 2


class PacketTableModel(QAbstractTableModel):
    HEADERS = [
        "序号",
        "时间（秒）",
        "间隔（毫秒）",
        "VBUS（V）",
        "IBUS（A）",
        "发送端角色",
        "消息类型",
        "中文摘要",
        "完整性",
    ]

    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._packets: list[dict[str, Any]] = []

    def set_packets(self, packets: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self._packets = list(packets)
        self.endResetModel()

    def packet(self, row: int) -> dict[str, Any] | None:
        if 0 <= row < len(self._packets):
            return self._packets[row]
        return None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._packets)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role == int(Qt.ItemDataRole.DisplayRole):
            if orientation == Qt.Orientation.Horizontal and 0 <= section < len(self.HEADERS):
                return self.HEADERS[section]
            if orientation == Qt.Orientation.Vertical:
                return section + 1
        return None

    def _column_value(self, packet: dict[str, Any], column: int) -> Any:
        pd = packet.get("pd") or {}
        decoded = packet.get("decoded") or {}
        frame = packet.get("frame") or {}
        if column == 0:
            return packet.get("index")
        if column == 1:
            return packet.get("time_s")
        if column == 2:
            return packet.get("delta_ms_from_previous")
        if column == 3:
            return packet.get("vbus_v")
        if column == 4:
            return packet.get("ibus_a")
        if column == 5:
            role = pd.get("port_power_role")
            data_role = pd.get("port_data_role")
            role_zh = {"Source": "源", "Sink": "受电端"}.get(role, role or "-")
            return f"{role_zh} / {data_role or '-'}"
        if column == 6:
            return message_label(pd.get("message_name"))
        if column == 7:
            return packet_summary_zh(packet)
        if column == 8:
            issues = []
            if frame.get("length_matches") is False:
                issues.append("帧长度不符")
            if pd and pd.get("payload_len_matches_header") is False:
                issues.append("负载长度不符")
            reassembly = decoded.get("extended_reassembly") or {}
            if reassembly.get("status") == "partial":
                issues.append("等待后续分块")
            return "、".join(issues) if issues else "正常"
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid() or not (0 <= index.row() < len(self._packets)):
            return None
        packet = self._packets[index.row()]
        value = self._column_value(packet, index.column())
        if role == PACKET_ROLE:
            return packet
        if role == SORT_ROLE:
            return value if value is not None else float("-inf")
        if role == int(Qt.ItemDataRole.DisplayRole):
            if value is None:
                return "-"
            if index.column() == 1:
                return str(value).removesuffix(".0")
            if index.column() in {3, 4} and isinstance(value, (int, float)):
                return f"{value:.6f}".rstrip("0").rstrip(".")
            if index.column() == 2 and isinstance(value, (int, float)):
                return f"{value:.3f}".rstrip("0").rstrip(".")
            return str(value)
        if role == int(Qt.ItemDataRole.TextAlignmentRole) and index.column() <= 4:
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        if role == int(Qt.ItemDataRole.ForegroundRole):
            name = (packet.get("pd") or {}).get("message_name")
            if name == "GoodCRC":
                return QColor("#7c8799")
            if name in {"Reject", "Not_Supported", "Soft_Reset"}:
                return QColor("#ff8a80")
            if name in {"Accept", "PS_RDY"}:
                return QColor("#72d6a5")
            if (packet.get("pd") or {}).get("message_class") == "extended":
                return QColor("#82b7ff")
        return None


class PacketFilterProxyModel(QSortFilterProxyModel):
    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._query = ""
        self._message_class = "all"
        self._hide_goodcrc = False
        self.setSortRole(SORT_ROLE)
        self.setDynamicSortFilter(True)

    def set_query(self, text: str) -> None:
        self._query = text.strip().lower()
        self._refresh_rows()

    def set_message_class(self, message_class: str) -> None:
        self._message_class = message_class
        self._refresh_rows()

    def set_hide_goodcrc(self, hide: bool) -> None:
        self._hide_goodcrc = hide
        self._refresh_rows()

    def _refresh_rows(self) -> None:
        self.beginFilterChange()
        self.endFilterChange(QSortFilterProxyModel.Direction.Rows)

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        model = self.sourceModel()
        if not isinstance(model, PacketTableModel):
            return True
        packet = model.packet(source_row)
        if packet is None:
            return False
        pd = packet.get("pd") or {}
        name = str(pd.get("message_name") or "")
        if self._hide_goodcrc and name == "GoodCRC":
            return False
        if self._message_class != "all" and pd.get("message_class") != self._message_class:
            return False
        if not self._query:
            return True
        frame = packet.get("frame") or {}
        haystack = " ".join(
            [
                name,
                message_label(name),
                packet_summary_zh(packet),
                str(frame.get("raw_hex") or ""),
                str(frame.get("payload_hex") or ""),
                str(packet.get("time_s") or ""),
            ]
        ).lower()
        return self._query in haystack
