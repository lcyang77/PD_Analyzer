from __future__ import annotations

from typing import Any


MESSAGE_ZH = {
    "GoodCRC": "确认应答",
    "GotoMin": "降至最低功率",
    "Accept": "接受",
    "Reject": "拒绝",
    "Ping": "在线探测",
    "PS_RDY": "电源就绪",
    "Get_Source_Cap": "获取源能力",
    "Get_Sink_Cap": "获取受电端能力",
    "DR_Swap": "数据角色交换",
    "PR_Swap": "电源角色交换",
    "VCONN_Swap": "VCONN 角色交换",
    "Wait": "等待",
    "Soft_Reset": "软复位",
    "Data_Reset": "数据复位",
    "Data_Reset_Complete": "数据复位完成",
    "Not_Supported": "不支持",
    "Get_Source_Cap_Extended": "获取扩展源能力",
    "Get_Status": "获取状态",
    "FR_Swap": "快速角色交换",
    "Get_PPS_Status": "获取 PPS 状态",
    "Get_Country_Codes": "获取国家代码",
    "Get_Sink_Cap_Extended": "获取扩展受电端能力",
    "Get_Source_Info": "获取源信息",
    "Get_Revision": "获取版本",
    "Source_Capabilities": "源能力",
    "Request": "供电请求",
    "BIST": "内建自检",
    "Sink_Capabilities": "受电端能力",
    "Battery_Status": "电池状态",
    "Alert": "告警",
    "Get_Country_Info": "获取国家信息",
    "Enter_USB": "进入 USB 模式",
    "EPR_Request": "EPR 供电请求",
    "EPR_Mode": "EPR 模式",
    "Source_Info": "源信息",
    "Revision": "版本信息",
    "Vendor_Defined": "厂商自定义消息",
    "Source_Capabilities_Extended": "扩展源能力",
    "Status": "状态",
    "Sink_Capabilities_Extended": "扩展受电端能力",
    "Extended_Control": "扩展控制",
    "EPR_Source_Capabilities": "EPR 源能力",
    "EPR_Sink_Capabilities": "EPR 受电端能力",
    "Vendor_Defined_Extended": "扩展厂商自定义消息",
    "EPR_Get_Source_Cap": "获取 EPR 源能力",
    "EPR_Get_Sink_Cap": "获取 EPR 受电端能力",
    "EPR_Keep_Alive": "EPR 保活",
    "EPR_Keep_Alive_Ack": "EPR 保活确认",
}


FIELD_LABELS = {
    "frame": "分析仪帧",
    "pd": "PD 消息头",
    "decoded": "语义解码",
    "index": "序号",
    "rowid": "数据库行号",
    "time_s": "时间（秒）",
    "delta_ms_from_previous": "距上一包（毫秒）",
    "vbus_v": "VBUS（伏）",
    "ibus_a": "IBUS（安）",
    "raw_hex": "原始十六进制",
    "payload_hex": "PD 负载",
    "header_hex": "消息头",
    "message_name": "消息类型",
    "message_class": "消息类别",
    "message_type": "消息类型编号",
    "spec_revision": "PD 规范版本",
    "port_power_role": "发送端电源角色",
    "port_data_role": "发送端数据角色",
    "message_id": "消息 ID",
    "num_data_objects": "数据对象数量",
    "extended": "扩展消息",
    "extended_header": "扩展消息头",
    "data_size": "完整数据长度",
    "request_chunk": "请求分块",
    "chunk_number": "分块编号",
    "chunked": "使用分块",
    "extended_reassembly": "扩展消息重组",
    "complete_extended": "完整扩展消息",
    "status": "状态",
    "complete": "重组完成",
    "assembled_data_len": "已重组字节数",
    "chunk_numbers": "已接收分块",
    "missing_chunk_numbers": "缺失分块",
    "summary": "摘要",
    "pdos": "供电能力对象（PDO）",
    "request": "请求对象（RDO）",
    "epr_request": "EPR 请求",
    "epr_mode": "EPR 模式数据",
    "extended_control": "扩展控制数据",
    "copied_source_pdo": "请求携带的源 PDO 副本",
    "advertised_source_pdo": "此前公布的源 PDO",
    "copied_pdo_matches_advertised": "PDO 副本匹配",
    "object_position": "PDO 位置",
    "operating_current_a": "工作电流（安）",
    "max_operating_current_a": "最大工作电流（安）",
    "operating_power_w": "工作功率（瓦）",
    "output_voltage_v": "输出电压（伏）",
    "epr_capable": "支持 EPR",
    "min_voltage_v": "最低电压（伏）",
    "max_voltage_v": "最高电压（伏）",
    "max_current_a": "最大电流（安）",
    "pdp_w": "PDP（瓦）",
    "power_range": "功率范围",
    "length_matches": "分析仪帧长度匹配",
    "payload_len_matches_header": "负载长度匹配",
}


def message_label(name: str | None, bilingual: bool = True) -> str:
    if not name:
        return "未知消息"
    chinese = MESSAGE_ZH.get(name)
    if chinese is None:
        return name
    return f"{chinese}（{name}）" if bilingual else chinese


def pdo_summary_zh(pdo: dict[str, Any]) -> str:
    pdo_type = pdo.get("pdo_type")
    apdo_type = pdo.get("apdo_type_code")
    if pdo_type == "Fixed Supply":
        return f"固定档 {pdo.get('voltage_v', '-'):g}V / {pdo.get('max_current_a', '-'):g}A"
    if pdo_type == "Battery":
        return (
            f"电池 {pdo.get('min_voltage_v', '-'):g}-{pdo.get('max_voltage_v', '-'):g}V，"
            f"最大 {pdo.get('max_power_w', '-'):g}W"
        )
    if pdo_type == "Variable Supply":
        return (
            f"可变电压 {pdo.get('min_voltage_v', '-'):g}-{pdo.get('max_voltage_v', '-'):g}V，"
            f"最大 {pdo.get('max_current_a', '-'):g}A"
        )
    if apdo_type == 0:
        return (
            f"PPS {pdo.get('min_voltage_v', '-'):g}-{pdo.get('max_voltage_v', '-'):g}V，"
            f"最大 {pdo.get('max_current_a', '-'):g}A"
        )
    if apdo_type == 1:
        return (
            f"EPR AVS {pdo.get('min_voltage_v', '-'):g}-{pdo.get('max_voltage_v', '-'):g}V，"
            f"PDP {pdo.get('pdp_w', '-'):g}W"
        )
    if apdo_type == 2:
        return "SPR AVS 9-20V"
    return str(pdo.get("summary") or pdo.get("raw") or "未知 PDO")


def packet_summary_zh(packet: dict[str, Any]) -> str:
    pd = packet.get("pd") or {}
    decoded = packet.get("decoded") or {}
    name = str(pd.get("message_name") or "")
    if decoded.get("pdos"):
        return "；".join(pdo_summary_zh(pdo) for pdo in decoded["pdos"] if pdo.get("raw") != "0x00000000")
    if decoded.get("request"):
        request = decoded["request"]
        position = request.get("object_position", "-")
        if request.get("output_voltage_v") is not None:
            return (
                f"请求 PDO{position}：{request['output_voltage_v']:g}V / "
                f"{request.get('operating_current_a', 0):g}A"
            )
        if request.get("operating_current_a") is not None:
            return f"请求 PDO{position}：{request['operating_current_a']:g}A"
        if request.get("operating_power_w") is not None:
            return f"请求 PDO{position}：{request['operating_power_w']:g}W"
    control = decoded.get("extended_control") or {}
    if control.get("type"):
        return message_label(str(control["type"]))
    epr_mode = decoded.get("epr_mode") or {}
    if epr_mode:
        return str(epr_mode.get("summary") or message_label(name))
    reassembly = decoded.get("extended_reassembly") or {}
    if reassembly.get("status") == "partial":
        return (
            f"分块 {pd.get('extended_header', {}).get('chunk_number', 0)}，"
            f"已重组 {reassembly.get('assembled_data_len', 0)}/{reassembly.get('data_size', 0)} 字节"
        )
    if reassembly.get("status") == "chunk_requested":
        return f"请求分块 {reassembly.get('requested_chunk_number', 0)}"
    return message_label(name, bilingual=False)


def field_label(name: str) -> str:
    return FIELD_LABELS.get(name, name)

