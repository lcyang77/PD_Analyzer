#!/usr/bin/env python3
"""Decode USB-PD analyzer SQLite captures into Codex-friendly reports.

The target database shape is:
  pd_chart(Time REAL, VBUS REAL, IBUS REAL, CC1 REAL, CC2 REAL)
  pd_table(Time REAL, Vbus REAL, Ibus REAL, Raw BLOB)
  pd_table_key(key INTEGER)

The Raw frame used by this analyzer has a 6-byte wrapper:
  byte 0       lower 6 bits = total raw length - 1, upper 2 bits = flags
  bytes 1..4  capture timestamp in milliseconds, little endian
  byte 5      analyzer context/tag byte
  bytes 6..   USB-PD payload. Payload starts with the 16-bit PD header.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sqlite3
import statistics
import sys
from pathlib import Path
from typing import Any


TimeRange = tuple[float | None, float | None]


RAW_FIELD_CANDIDATES = {
    "time": ["Time", "time", "timestamp", "timestamp_s", "time_s"],
    "vbus": ["VBUS", "Vbus", "vbus", "vbus_v"],
    "ibus": ["IBUS", "Ibus", "ibus", "ibus_a"],
    "cc": ["CC", "cc", "cc_v"],
    "cc1": ["CC1", "cc1", "cc1_v"],
    "cc2": ["CC2", "cc2", "cc2_v"],
    "dp": ["DP", "dp", "D+", "d+", "DPLUS", "dplus", "dp_v", "dplus_v"],
    "dm": ["DM", "dm", "D-", "d-", "DMINUS", "dminus", "dm_v", "dminus_v"],
    "dpdm": ["DPDM", "dpdm", "DP_DM", "dp_dm", "dpdm_v"],
}


CONTROL_MESSAGE_TYPES = {
    1: "GoodCRC",
    2: "GotoMin",
    3: "Accept",
    4: "Reject",
    5: "Ping",
    6: "PS_RDY",
    7: "Get_Source_Cap",
    8: "Get_Sink_Cap",
    9: "DR_Swap",
    10: "PR_Swap",
    11: "VCONN_Swap",
    12: "Wait",
    13: "Soft_Reset",
    14: "Data_Reset",
    15: "Data_Reset_Complete",
    16: "Not_Supported",
    17: "Get_Source_Cap_Extended",
    18: "Get_Status",
    19: "FR_Swap",
    20: "Get_PPS_Status",
    21: "Get_Country_Codes",
    22: "Get_Sink_Cap_Extended",
    23: "Get_Source_Info",
    24: "Get_Revision",
}

DATA_MESSAGE_TYPES = {
    1: "Source_Capabilities",
    2: "Request",
    3: "BIST",
    4: "Sink_Capabilities",
    5: "Battery_Status",
    6: "Alert",
    7: "Get_Country_Info",
    8: "Enter_USB",
    9: "EPR_Request",
    10: "EPR_Mode",
    11: "Source_Info",
    12: "Revision",
    15: "Vendor_Defined",
}

EXTENDED_MESSAGE_TYPES = {
    1: "Source_Capabilities_Extended",
    2: "Status",
    3: "Get_Battery_Cap",
    4: "Get_Battery_Status",
    5: "Battery_Capabilities",
    6: "Get_Manufacturer_Info",
    7: "Manufacturer_Info",
    8: "Security_Request",
    9: "Security_Response",
    10: "Firmware_Update_Request",
    11: "Firmware_Update_Response",
    12: "PPS_Status",
    13: "Country_Info",
    14: "Country_Codes",
    15: "Sink_Capabilities_Extended",
    16: "Extended_Control",
    17: "EPR_Source_Capabilities",
    18: "EPR_Sink_Capabilities",
    30: "Vendor_Defined_Extended",
}

SPEC_REVISIONS = {
    0: "USB-PD 1.0",
    1: "USB-PD 2.0",
    2: "USB-PD 3.x",
    3: "Reserved",
}

POWER_ROLES = {
    0: "Sink",
    1: "Source",
}

DATA_ROLES = {
    0: "UFP",
    1: "DFP",
}

PDO_TYPES = {
    0: "Fixed Supply",
    1: "Battery",
    2: "Variable Supply",
    3: "Augmented PDO",
}

APDO_TYPES = {
    0: "SPR Programmable Power Supply",
    1: "EPR Adjustable Voltage Supply",
    2: "SPR Adjustable Voltage Supply",
    3: "Reserved",
}

EPR_MODE_ACTIONS = {
    1: "Enter EPR Mode",
    2: "Enter Acknowledged",
    3: "Enter Succeeded",
    4: "Enter Failed",
    5: "Exit EPR Mode",
}

EPR_MODE_FAILURES = {
    0: "Unknown cause",
    1: "Cable not EPR capable",
    2: "Source failed to become VCONN source",
    3: "EPR capable bit not set in RDO",
    4: "Source unable to enter EPR mode",
    5: "EPR capable bit not set in PDO",
}

EXTENDED_CONTROL_TYPES = {
    1: "EPR_Get_Source_Cap",
    2: "EPR_Get_Sink_Cap",
    3: "EPR_Keep_Alive",
    4: "EPR_Keep_Alive_Ack",
}

SVDM_COMMAND_TYPES = {
    0: "REQ",
    1: "ACK",
    2: "NAK",
    3: "BUSY",
}

SVDM_COMMANDS = {
    1: "Discover Identity",
    2: "Discover SVIDs",
    3: "Discover Modes",
    4: "Enter Mode",
    5: "Exit Mode",
    6: "Attention",
}

VENDOR_IDS = {
    0x05C6: "Qualcomm",
    0x12D1: "Huawei",
    0xFF00: "USB-IF structured VDM SID",
}

CHART_CHANNELS = {
    "VBUS": {
        "tuple_index": 2,
        "unit": "V",
        "epsilon": 0.025,
        "major_delta": 0.05,
        "thresholds": [0.1, 1.0, 4.5, 5.0, 6.0, 8.0, 8.5, 9.0],
    },
    "IBUS": {
        "tuple_index": 3,
        "unit": "A",
        "epsilon": 0.025,
        "major_delta": 0.05,
        "thresholds": [0.01, 0.1, 0.5, 1.0, 1.5, 2.0, 2.5, 2.9, 3.0],
    },
    "CC1": {
        "tuple_index": 4,
        "unit": "V",
        "epsilon": 0.01,
        "major_delta": 0.03,
        "thresholds": [0.05, 0.1, 0.5, 1.0, 2.0, 3.0],
    },
    "CC2": {
        "tuple_index": 5,
        "unit": "V",
        "epsilon": 0.01,
        "major_delta": 0.03,
        "thresholds": [0.7, 1.0, 1.5, 1.8, 2.0, 3.0],
    },
}


def round_float(value: Any, digits: int = 6) -> Any:
    if isinstance(value, float):
        return round(value, digits)
    return value


def volts(raw: int, unit_v: float) -> float:
    return round(raw * unit_v, 4)


def amps(raw: int, unit_a: float) -> float:
    return round(raw * unit_a, 4)


def watts(raw: int, unit_w: float) -> float:
    return round(raw * unit_w, 4)


def hex32(value: int) -> str:
    return f"0x{value:08x}"


def hex16(value: int) -> str:
    return f"0x{value:04x}"


def vendor_name(vid: int) -> str | None:
    return VENDOR_IDS.get(vid)


def parse_time_value(text: str) -> float:
    value_text = text.strip()
    if not value_text:
        raise argparse.ArgumentTypeError("time value must not be empty")

    if ":" not in value_text:
        try:
            value = float(value_text)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"invalid time value {text!r}; use seconds or HH:MM:SS.sss"
            ) from exc
    else:
        parts = value_text.split(":")
        if len(parts) not in {2, 3} or any(part == "" for part in parts):
            raise argparse.ArgumentTypeError(
                f"invalid time value {text!r}; use MM:SS.sss or HH:MM:SS.sss"
            )
        try:
            seconds = float(parts[-1])
            minutes = int(parts[-2])
            hours = int(parts[-3]) if len(parts) == 3 else 0
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"invalid time value {text!r}; use MM:SS.sss or HH:MM:SS.sss"
            ) from exc
        if hours < 0 or minutes < 0 or minutes >= 60 or seconds < 0 or seconds >= 60:
            raise argparse.ArgumentTypeError(
                f"invalid time value {text!r}; minutes and seconds must be in 0..59"
            )
        value = (hours * 3600.0) + (minutes * 60.0) + seconds

    if not math.isfinite(value):
        raise argparse.ArgumentTypeError("time value must be a finite number of seconds")
    return value


def normalize_time_range(start_s: float | None, end_s: float | None) -> TimeRange | None:
    if start_s is None and end_s is None:
        return None
    for label, value in (("--start-time", start_s), ("--end-time", end_s)):
        if value is not None and not math.isfinite(value):
            raise ValueError(f"{label} must be a finite number of seconds.")
    if start_s is not None and end_s is not None and start_s > end_s:
        raise ValueError("--start-time must be less than or equal to --end-time.")
    return (start_s, end_s)


def time_range_where(
    time_range: TimeRange | None,
    column: str = "Time",
) -> tuple[str, list[float]]:
    clauses = ["1=1"]
    params: list[float] = []
    if time_range is None:
        return " and ".join(clauses), params

    start_s, end_s = time_range
    if start_s is not None:
        clauses.append(f"{column} >= ?")
        params.append(start_s)
    if end_s is not None:
        clauses.append(f"{column} <= ?")
        params.append(end_s)
    return " and ".join(clauses), params


def time_range_contains(time_s: float, time_range: TimeRange | None) -> bool:
    if time_range is None:
        return True
    start_s, end_s = time_range
    if start_s is not None and time_s < start_s:
        return False
    if end_s is not None and time_s > end_s:
        return False
    return True


def time_range_metadata(
    time_range: TimeRange | None,
    matching_rows: dict[str, int | None] | None = None,
) -> dict[str, Any]:
    start_s, end_s = time_range if time_range is not None else (None, None)
    metadata: dict[str, Any] = {
        "enabled": time_range is not None,
        "start_time_s": round_float(start_s),
        "end_time_s": round_float(end_s),
        "semantics": "inclusive filter on SQLite Time values in seconds",
    }
    if matching_rows is not None:
        metadata["matching_rows"] = matching_rows
    return metadata


def time_range_label(time_range: TimeRange | None) -> str:
    if time_range is None:
        return "all"
    start_s, end_s = time_range
    start = format_num(start_s) if start_s is not None else "start"
    end = format_num(end_s) if end_s is not None else "end"
    return f"{start}s to {end}s"


def filename_time_part(value: float | None, fallback: str) -> str:
    if value is None:
        return fallback
    part = f"{value:g}"
    if float(part) != value:
        part = str(value)
    return part.replace("-", "m").replace(".", "p")


def stem_with_time_range(stem: str, time_range: TimeRange | None) -> str:
    if time_range is None:
        return stem
    start_s, end_s = time_range
    return (
        f"{stem}.t{filename_time_part(start_s, 'start')}-"
        f"{filename_time_part(end_s, 'end')}s"
    )


def decode_frame(raw: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "raw_len": len(raw),
        "raw_hex": raw.hex(" "),
    }
    if len(raw) < 6:
        result["error"] = "raw frame shorter than 6-byte analyzer wrapper"
        return result

    first = raw[0]
    encoded_total_length = (first & 0x3F) + 1
    capture_time_ms = int.from_bytes(raw[1:5], "little")
    tag = raw[5]

    result.update(
        {
            "frame0_hex": f"0x{first:02x}",
            "encoded_total_length": encoded_total_length,
            "length_matches": encoded_total_length == len(raw),
            "flag_bits": (first >> 6) & 0x03,
            "flag_bits_binary": f"{(first >> 6) & 0x03:02b}",
            "capture_time_ms": capture_time_ms,
            "tag_hex": f"0x{tag:02x}",
            "payload_len": max(0, len(raw) - 6),
            "payload_hex": raw[6:].hex(" "),
        }
    )
    return result


def decode_pd_header(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 2:
        return None

    header = int.from_bytes(payload[:2], "little")
    msg_type = header & 0x1F
    num_objects = (header >> 12) & 0x07
    is_extended = bool((header >> 15) & 0x01)
    if is_extended:
        message_class = "extended"
        name_map = EXTENDED_MESSAGE_TYPES
    else:
        message_class = "data" if num_objects else "control"
        name_map = DATA_MESSAGE_TYPES if num_objects else CONTROL_MESSAGE_TYPES
    expected_len = 2 + (num_objects * 4)
    object_bytes = payload[2:]
    objects = [
        int.from_bytes(object_bytes[pos : pos + 4], "little")
        for pos in range(0, min(len(object_bytes), num_objects * 4), 4)
        if len(object_bytes[pos : pos + 4]) == 4
    ]

    decoded: dict[str, Any] = {
        "header_hex": hex16(header),
        "raw_header": header,
        "message_class": message_class,
        "message_type": msg_type,
        "message_name": name_map.get(msg_type, f"Unknown_{msg_type}"),
        "spec_revision_code": (header >> 6) & 0x03,
        "spec_revision": SPEC_REVISIONS.get((header >> 6) & 0x03, "Unknown"),
        "port_power_role_code": (header >> 8) & 0x01,
        "port_power_role": POWER_ROLES.get((header >> 8) & 0x01, "Unknown"),
        "port_data_role_code": (header >> 5) & 0x01,
        "port_data_role": DATA_ROLES.get((header >> 5) & 0x01, "Unknown"),
        "message_id": (header >> 9) & 0x07,
        "num_data_objects": num_objects,
        "extended": is_extended,
        "expected_payload_len": expected_len,
        "payload_len_matches_header": len(payload) == expected_len,
        "object_words": [hex32(obj) for obj in objects],
    }

    if is_extended and len(payload) >= 4:
        ext_header = int.from_bytes(payload[2:4], "little")
        data_size = ext_header & 0x1FF
        request_chunk = bool((ext_header >> 10) & 1)
        chunk_number = (ext_header >> 11) & 0x0F
        chunked = bool((ext_header >> 15) & 1)
        available_data_len = max(0, len(payload) - 4)
        if request_chunk:
            chunk_offset = None
            expected_chunk_data_len = 0
        elif chunked:
            chunk_offset = chunk_number * 26
            expected_chunk_data_len = min(26, max(0, data_size - chunk_offset))
        else:
            chunk_offset = 0
            expected_chunk_data_len = data_size
        chunk_data_len = min(expected_chunk_data_len, available_data_len)
        data = payload[4 : 4 + chunk_data_len]
        padding = payload[4 + chunk_data_len :]
        decoded["extended_header"] = {
            "raw": hex16(ext_header),
            "data_size": data_size,
            "request_chunk": request_chunk,
            "chunk_number": chunk_number,
            "chunked": chunked,
        }
        decoded["extended_chunk_offset"] = chunk_offset
        decoded["extended_chunk_data_len_expected"] = expected_chunk_data_len
        decoded["extended_data_len_available"] = len(data)
        decoded["extended_data_hex"] = data.hex(" ")
        decoded["extended_data_words"] = [
            hex32(int.from_bytes(data[pos : pos + 4].ljust(4, b"\x00"), "little"))
            for pos in range(0, len(data), 4)
        ]
        decoded["extended_padding_hex"] = padding.hex(" ")
        decoded["extended_padding_all_zero"] = all(byte == 0 for byte in padding)
        decoded["extended_chunk_data_size_satisfied"] = (
            len(data) == expected_chunk_data_len
        )
        # Kept for compatibility with previous JSON consumers. For a chunked
        # message this now means that the current chunk has its expected size;
        # full-message completion is reported by extended_reassembly.
        decoded["extended_data_size_satisfied"] = (
            len(data) == expected_chunk_data_len
        )

    return decoded


def decode_pdo(value: int, index: int) -> dict[str, Any]:
    pdo_type = (value >> 30) & 0x03
    decoded: dict[str, Any] = {
        "index": index,
        "raw": hex32(value),
        "pdo_type_code": pdo_type,
        "pdo_type": PDO_TYPES.get(pdo_type, "Unknown"),
    }

    if pdo_type == 0:
        voltage_raw = (value >> 10) & 0x3FF
        current_raw = value & 0x3FF
        decoded.update(
            {
                "voltage_v": volts(voltage_raw, 0.05),
                "max_current_a": amps(current_raw, 0.01),
                "dual_role_power": bool((value >> 29) & 1),
                "usb_suspend_supported": bool((value >> 28) & 1),
                "unconstrained_power": bool((value >> 27) & 1),
                "usb_communications_capable": bool((value >> 26) & 1),
                "dual_role_data": bool((value >> 25) & 1),
                "unchunked_extended_messages_supported": bool((value >> 24) & 1),
                "peak_current_code": (value >> 20) & 0x03,
                "summary": f"Fixed {volts(voltage_raw, 0.05):g}V {amps(current_raw, 0.01):g}A",
            }
        )
    elif pdo_type == 1:
        min_voltage_raw = (value >> 10) & 0x3FF
        max_voltage_raw = (value >> 20) & 0x3FF
        power_raw = value & 0x3FF
        decoded.update(
            {
                "min_voltage_v": volts(min_voltage_raw, 0.05),
                "max_voltage_v": volts(max_voltage_raw, 0.05),
                "max_power_w": watts(power_raw, 0.25),
                "summary": (
                    f"Battery {volts(min_voltage_raw, 0.05):g}-"
                    f"{volts(max_voltage_raw, 0.05):g}V {watts(power_raw, 0.25):g}W"
                ),
            }
        )
    elif pdo_type == 2:
        min_voltage_raw = (value >> 10) & 0x3FF
        max_voltage_raw = (value >> 20) & 0x3FF
        current_raw = value & 0x3FF
        decoded.update(
            {
                "min_voltage_v": volts(min_voltage_raw, 0.05),
                "max_voltage_v": volts(max_voltage_raw, 0.05),
                "max_current_a": amps(current_raw, 0.01),
                "summary": (
                    f"Variable {volts(min_voltage_raw, 0.05):g}-"
                    f"{volts(max_voltage_raw, 0.05):g}V {amps(current_raw, 0.01):g}A"
                ),
            }
        )
    else:
        apdo_type = (value >> 28) & 0x03
        if apdo_type == 0:
            min_voltage_raw = (value >> 8) & 0xFF
            max_voltage_raw = (value >> 17) & 0xFF
            current_raw = value & 0x7F
            decoded.update(
                {
                    "apdo_type_code": apdo_type,
                    "apdo_type": APDO_TYPES.get(apdo_type, "Unknown"),
                    "min_voltage_v": volts(min_voltage_raw, 0.1),
                    "max_voltage_v": volts(max_voltage_raw, 0.1),
                    "max_current_a": amps(current_raw, 0.05),
                    "pps_power_limited": bool((value >> 27) & 1),
                    "summary": (
                        f"PPS {volts(min_voltage_raw, 0.1):g}-"
                        f"{volts(max_voltage_raw, 0.1):g}V {amps(current_raw, 0.05):g}A"
                    ),
                }
            )
        elif apdo_type == 1:
            min_voltage_raw = (value >> 8) & 0xFF
            max_voltage_raw = (value >> 17) & 0x1FF
            pdp_raw = value & 0xFF
            decoded.update(
                {
                    "apdo_type_code": apdo_type,
                    "apdo_type": APDO_TYPES.get(apdo_type, "Unknown"),
                    "min_voltage_v": volts(min_voltage_raw, 0.1),
                    "max_voltage_v": volts(max_voltage_raw, 0.1),
                    "pdp_w": watts(pdp_raw, 1.0),
                    "peak_current_code": (value >> 26) & 0x03,
                    "summary": (
                        f"EPR AVS {volts(min_voltage_raw, 0.1):g}-"
                        f"{volts(max_voltage_raw, 0.1):g}V "
                        f"{watts(pdp_raw, 1.0):g}W PDP"
                    ),
                }
            )
        elif apdo_type == 2:
            current_15v_raw = (value >> 10) & 0x3FF
            current_20v_raw = value & 0x3FF
            decoded.update(
                {
                    "apdo_type_code": apdo_type,
                    "apdo_type": APDO_TYPES.get(apdo_type, "Unknown"),
                    "min_voltage_v": 9.0,
                    "max_voltage_v": 20.0,
                    "max_current_9v_to_15v_a": amps(current_15v_raw, 0.01),
                    "max_current_15v_to_20v_a": amps(current_20v_raw, 0.01),
                    "peak_current_code": (value >> 26) & 0x03,
                    "summary": (
                        "SPR AVS 9-20V "
                        f"{amps(current_15v_raw, 0.01):g}A@9-15V "
                        f"{amps(current_20v_raw, 0.01):g}A@15-20V"
                    ),
                }
            )
        else:
            decoded.update(
                {
                    "apdo_type_code": apdo_type,
                    "apdo_type": APDO_TYPES.get(apdo_type, "Unknown"),
                    "summary": f"APDO subtype {apdo_type} raw {hex32(value)}",
                }
            )

    return decoded


def decode_rdo(value: int, source_pdos: list[dict[str, Any]] | None) -> dict[str, Any]:
    object_position = (value >> 28) & 0x0F
    selected = None
    if source_pdos and 1 <= object_position <= len(source_pdos):
        selected = source_pdos[object_position - 1]

    decoded: dict[str, Any] = {
        "raw": hex32(value),
        "object_position": object_position,
        "give_back": bool((value >> 27) & 1),
        "capability_mismatch": bool((value >> 26) & 1),
        "usb_communications_capable": bool((value >> 25) & 1),
        "no_usb_suspend": bool((value >> 24) & 1),
        "unchunked_extended_messages_supported": bool((value >> 23) & 1),
        "epr_capable": bool((value >> 22) & 1),
        "selected_source_pdo": selected,
    }

    selected_type = selected.get("pdo_type_code") if selected else None
    selected_apdo_type = selected.get("apdo_type_code") if selected else None
    if selected_type == 1:
        operating_power_raw = (value >> 10) & 0x3FF
        max_power_raw = value & 0x3FF
        decoded.update(
            {
                "operating_power_w": watts(operating_power_raw, 0.25),
                "max_operating_power_w": watts(max_power_raw, 0.25),
                "summary": (
                    f"Request PDO{object_position} "
                    f"{watts(operating_power_raw, 0.25):g}W "
                    f"(max {watts(max_power_raw, 0.25):g}W)"
                ),
            }
        )
    elif selected_type == 3 and selected_apdo_type == 0:
        output_voltage_raw = (value >> 9) & 0x7FF
        operating_current_raw = value & 0x7F
        decoded.update(
            {
                "output_voltage_v": volts(output_voltage_raw, 0.02),
                "operating_current_a": amps(operating_current_raw, 0.05),
                "summary": (
                    f"APDO request PDO{object_position} "
                    f"{volts(output_voltage_raw, 0.02):g}V "
                    f"{amps(operating_current_raw, 0.05):g}A"
                ),
            }
        )
    elif selected_type == 3 and selected_apdo_type in {1, 2}:
        output_voltage_raw = (value >> 9) & 0xFFF
        operating_current_raw = value & 0x7F
        decoded.update(
            {
                "output_voltage_v": volts(output_voltage_raw, 0.025),
                "operating_current_a": amps(operating_current_raw, 0.05),
                "summary": (
                    f"AVS request PDO{object_position} "
                    f"{volts(output_voltage_raw, 0.025):g}V "
                    f"{amps(operating_current_raw, 0.05):g}A"
                ),
            }
        )
    else:
        operating_current_raw = (value >> 10) & 0x3FF
        max_current_raw = value & 0x3FF
        decoded.update(
            {
                "operating_current_a": amps(operating_current_raw, 0.01),
                "max_operating_current_a": amps(max_current_raw, 0.01),
                "summary": (
                    f"Request PDO{object_position} "
                    f"{amps(operating_current_raw, 0.01):g}A "
                    f"(max {amps(max_current_raw, 0.01):g}A)"
                ),
            }
        )

    return decoded


def decode_vdm(objects: list[int]) -> dict[str, Any]:
    if not objects:
        return {}

    first = objects[0]
    svid = (first >> 16) & 0xFFFF
    is_structured = bool((first >> 15) & 1)
    decoded: dict[str, Any] = {
        "vdm_header_raw": hex32(first),
        "svid": hex16(svid),
        "svid_name": vendor_name(svid),
        "vdm_type": "Structured" if is_structured else "Unstructured",
    }

    if not is_structured:
        decoded["vendor_payload_words"] = [hex32(obj) for obj in objects[1:]]
        return decoded

    command = first & 0x1F
    command_type = (first >> 6) & 0x03
    decoded.update(
        {
            "structured_vdm_version_code": (first >> 13) & 0x03,
            "object_position": (first >> 8) & 0x07,
            "command_type_code": command_type,
            "command_type": SVDM_COMMAND_TYPES.get(command_type, "Unknown"),
            "command_code": command,
            "command": SVDM_COMMANDS.get(command, f"Vendor/Unknown_{command}"),
        }
    )

    if command == 1 and command_type == 1 and len(objects) >= 4:
        id_header = objects[1]
        cert_stat = objects[2]
        product = objects[3]
        vid = id_header & 0xFFFF
        decoded["identity"] = {
            "id_header_raw": hex32(id_header),
            "usb_host_capable": bool((id_header >> 31) & 1),
            "usb_device_capable": bool((id_header >> 30) & 1),
            "product_type_ufp_or_dfp_code": (id_header >> 27) & 0x07,
            "modal_operation_supported": bool((id_header >> 26) & 1),
            "connector_type_code": (id_header >> 21) & 0x03,
            "usb_vendor_id": hex16(vid),
            "usb_vendor_name": vendor_name(vid),
            "cert_stat_vdo_raw": hex32(cert_stat),
            "product_vdo_raw": hex32(product),
            "usb_product_id": hex16((product >> 16) & 0xFFFF),
            "bcd_device": hex16(product & 0xFFFF),
        }
        if len(objects) > 4:
            decoded["identity"]["product_type_vdo_raw"] = hex32(objects[4])

    return decoded


def decode_extended_payload(header: dict[str, Any]) -> dict[str, Any]:
    ext = header.get("extended_header")
    if not ext:
        return {}

    data_hex = header.get("extended_data_hex") or ""
    data = bytes.fromhex(data_hex) if data_hex else b""
    decoded: dict[str, Any] = {
        "summary": (
            f"{header['message_name']} "
            f"{'chunked ' if ext.get('chunked') else ''}"
            f"data_size={ext.get('data_size')}B"
        ),
        "data_words": header.get("extended_data_words", []),
        "padding_hex": header.get("extended_padding_hex", ""),
        "padding_all_zero": header.get("extended_padding_all_zero"),
    }

    if len(data) >= 2:
        possible_vid = int.from_bytes(data[:2], "little")
        decoded["possible_vendor_id_le"] = hex16(possible_vid)
        decoded["possible_vendor_name"] = vendor_name(possible_vid)
        if vendor_name(possible_vid):
            decoded["summary"] += f"; payload starts with {vendor_name(possible_vid)} VID"

    if len(data) >= 4:
        decoded["first_data_word_le"] = hex32(int.from_bytes(data[:4], "little"))

    return decoded


def decode_epr_mode(value: int) -> dict[str, Any]:
    action = (value >> 24) & 0xFF
    data = (value >> 16) & 0xFF
    decoded: dict[str, Any] = {
        "raw": hex32(value),
        "action_code": action,
        "action": EPR_MODE_ACTIONS.get(action, f"Unknown_{action}"),
        "data": data,
    }
    if action == 1:
        decoded["epr_sink_operational_pdp_w"] = data
    elif action == 4:
        decoded["failure_reason"] = EPR_MODE_FAILURES.get(data, f"Unknown_{data}")
    decoded["summary"] = decoded["action"]
    if action == 1:
        decoded["summary"] += f" ({data}W operational PDP)"
    elif action == 4:
        decoded["summary"] += f": {decoded['failure_reason']}"
    return decoded


def decode_epr_request(
    objects: list[int],
    source_pdos: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    if not objects:
        return {"summary": "EPR request without data objects"}

    object_position = (objects[0] >> 28) & 0x0F
    copied_pdo = decode_pdo(objects[1], object_position) if len(objects) >= 2 else None
    effective_source_pdos = source_pdos
    if copied_pdo is not None and (
        not source_pdos or object_position < 1 or object_position > len(source_pdos)
    ):
        effective_source_pdos = [
            {"index": index + 1, "pdo_type_code": None, "raw": None}
            for index in range(max(0, object_position))
        ]
        if object_position >= 1:
            effective_source_pdos[object_position - 1] = copied_pdo

    request = decode_rdo(objects[0], effective_source_pdos)
    copied_matches = None
    advertised_pdo = None
    if source_pdos and 1 <= object_position <= len(source_pdos) and copied_pdo:
        advertised_pdo = source_pdos[object_position - 1]
        copied_matches = advertised_pdo.get("raw") == copied_pdo.get("raw")

    summary = request.get("summary", f"EPR Request PDO{object_position}")
    if copied_pdo:
        summary += f"; copied {copied_pdo.get('summary', copied_pdo.get('raw'))}"
    if copied_matches is False:
        summary += "; copied PDO does not match advertised PDO"

    return {
        "request": request,
        "copied_source_pdo": copied_pdo,
        "advertised_source_pdo": advertised_pdo,
        "copied_pdo_matches_advertised": copied_matches,
        "valid_object_count": len(objects) == 2,
        "summary": summary,
    }


def decode_extended_control(data: bytes) -> dict[str, Any]:
    if len(data) < 2:
        return {
            "error": "Extended Control Data Block shorter than 2 bytes",
            "data_hex": data.hex(" "),
            "summary": "Extended Control (truncated)",
        }
    control_type = data[0]
    control_data = data[1]
    name = EXTENDED_CONTROL_TYPES.get(control_type, f"Unknown_{control_type}")
    return {
        "type_code": control_type,
        "type": name,
        "data": control_data,
        "data_hex": data.hex(" "),
        "summary": name if control_data == 0 else f"{name} data=0x{control_data:02x}",
    }


def decode_complete_extended_message(
    header: dict[str, Any],
    data: bytes,
) -> dict[str, Any]:
    name = str(header.get("message_name", "Extended"))
    decoded: dict[str, Any] = {
        "data_hex": data.hex(" "),
        "data_len": len(data),
    }
    if name == "Extended_Control":
        control = decode_extended_control(data)
        decoded["extended_control"] = control
        decoded["summary"] = control["summary"]
    elif name in {"EPR_Source_Capabilities", "EPR_Sink_Capabilities"}:
        trailing = len(data) % 4
        pdo_bytes = data[:-trailing] if trailing else data
        pdos = [
            decode_pdo(int.from_bytes(pdo_bytes[pos : pos + 4], "little"), pos // 4 + 1)
            for pos in range(0, len(pdo_bytes), 4)
        ]
        for pdo in pdos:
            pdo["power_range"] = "SPR" if pdo["index"] <= 7 else "EPR"
        decoded["pdos"] = pdos
        decoded["trailing_data_hex"] = data[len(pdo_bytes) :].hex(" ")
        label = "EPR source capabilities" if "Source" in name else "EPR sink capabilities"
        decoded["summary"] = label + ": " + "; ".join(
            pdo.get("summary", pdo["raw"]) for pdo in pdos if int(pdo["raw"], 16) != 0
        )
    else:
        decoded["summary"] = f"{name} data_size={len(data)}B"
    return decoded


class ExtendedMessageAssembler:
    """Reassemble USB-PD chunked Extended Messages in capture order."""

    def __init__(self) -> None:
        self._states: dict[tuple[int, int, int], dict[str, Any]] = {}

    def add(self, header: dict[str, Any] | None) -> dict[str, Any] | None:
        if not header or not header.get("extended"):
            return None
        ext = header.get("extended_header") or {}
        data_size = int(ext.get("data_size") or 0)
        chunked = bool(ext.get("chunked"))
        request_chunk = bool(ext.get("request_chunk"))
        chunk_number = int(ext.get("chunk_number") or 0)
        data_hex = str(header.get("extended_data_hex") or "")
        chunk_data = bytes.fromhex(data_hex) if data_hex else b""

        if request_chunk:
            return {
                "status": "chunk_requested",
                "complete": False,
                "requested_chunk_number": chunk_number,
                "data_size": data_size,
            }

        if not chunked:
            complete = len(chunk_data) >= data_size
            return {
                "status": "complete" if complete else "truncated",
                "complete": complete,
                "data_size": data_size,
                "assembled_data_len": len(chunk_data),
                "chunk_numbers": [0],
                "data_hex": chunk_data[:data_size].hex(" "),
            }

        key = (
            int(header.get("message_type") or 0),
            int(header.get("port_power_role_code") or 0),
            int(header.get("port_data_role_code") or 0),
        )
        if chunk_number == 0 or key not in self._states:
            self._states[key] = {
                "data_size": data_size,
                "chunks": {},
            }
        state = self._states[key]
        if state["data_size"] != data_size:
            state = {"data_size": data_size, "chunks": {}}
            self._states[key] = state
        state["chunks"][chunk_number] = chunk_data

        expected_chunks = max(1, math.ceil(data_size / 26))
        contiguous = bytearray()
        present: list[int] = []
        for number in range(expected_chunks):
            part = state["chunks"].get(number)
            if part is None:
                break
            contiguous.extend(part)
            present.append(number)
        complete = len(contiguous) >= data_size and len(present) == expected_chunks
        result = {
            "status": "complete" if complete else "partial",
            "complete": complete,
            "data_size": data_size,
            "assembled_data_len": min(len(contiguous), data_size),
            "expected_chunk_count": expected_chunks,
            "chunk_numbers": sorted(state["chunks"]),
            "missing_chunk_numbers": [
                number for number in range(expected_chunks) if number not in state["chunks"]
            ],
        }
        if complete:
            result["data_hex"] = bytes(contiguous[:data_size]).hex(" ")
            del self._states[key]
        return result


def annotate_packet(
    payload: bytes, header: dict[str, Any] | None, source_pdos: list[dict[str, Any]] | None
) -> tuple[dict[str, Any], list[dict[str, Any]] | None]:
    if not header:
        return {}, source_pdos

    objects = [
        int(word, 16)
        for word in header.get("object_words", [])
    ]
    name = header["message_name"]
    decoded: dict[str, Any] = {}

    if header.get("extended"):
        extended = decode_extended_payload(header)
        decoded["extended"] = extended
        decoded["summary"] = extended.get("summary")
    elif name in {"Source_Capabilities", "Sink_Capabilities"}:
        pdos = [decode_pdo(obj, idx + 1) for idx, obj in enumerate(objects)]
        decoded["pdos"] = pdos
        decoded["summary"] = "; ".join(pdo.get("summary", pdo["raw"]) for pdo in pdos)
        if name == "Source_Capabilities":
            source_pdos = pdos
    elif name == "Request" and objects:
        request = decode_rdo(objects[0], source_pdos)
        decoded["request"] = request
        decoded["summary"] = request.get("summary")
    elif name == "EPR_Request" and objects:
        epr_request = decode_epr_request(objects, source_pdos)
        decoded["epr_request"] = epr_request
        decoded["request"] = epr_request.get("request")
        decoded["summary"] = epr_request.get("summary")
    elif name == "EPR_Mode" and objects:
        epr_mode = decode_epr_mode(objects[0])
        decoded["epr_mode"] = epr_mode
        decoded["summary"] = epr_mode.get("summary")
    elif name == "Vendor_Defined":
        vdm = decode_vdm(objects)
        decoded["vdm"] = vdm
        if vdm:
            cmd = vdm.get("command", "VDM")
            cmd_type = vdm.get("command_type")
            svid = vdm.get("svid_name") or vdm.get("svid")
            decoded["summary"] = f"{svid} {cmd_type + ' ' if cmd_type else ''}{cmd}"
    elif header["message_class"] == "control":
        decoded["summary"] = name

    return decoded, source_pdos


def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "select 1 from sqlite_master where type='table' and name=?",
        (name,),
    ).fetchone()
    return row is not None


def connect_read_only(db_path: Path) -> sqlite3.Connection:
    """Open an existing SQLite capture without permitting accidental writes."""

    uri = db_path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.execute("pragma query_only = on")
    return conn


def quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def table_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    if not table_exists(conn, table):
        return []
    return [str(row[1]) for row in conn.execute(f"pragma table_info({quote_identifier(table)})")]


def normalized_column_name(name: str) -> str:
    return "".join(char.lower() for char in name if char.isalnum())


def find_column(columns: list[str], candidates: list[str]) -> str | None:
    by_lower = {column.lower(): column for column in columns}
    for candidate in candidates:
        column = by_lower.get(candidate.lower())
        if column is not None:
            return column

    by_normalized = {normalized_column_name(column): column for column in columns}
    for candidate in candidates:
        column = by_normalized.get(normalized_column_name(candidate))
        if column is not None:
            return column
    return None


def table_count(conn: sqlite3.Connection, table: str) -> int | None:
    if not table_exists(conn, table):
        return None
    return int(conn.execute(f"select count(*) from {table}").fetchone()[0])


def table_count_in_time_range(
    conn: sqlite3.Connection,
    table: str,
    time_range: TimeRange | None,
) -> int | None:
    if not table_exists(conn, table):
        return None
    where, params = time_range_where(time_range)
    return int(conn.execute(f"select count(*) from {table} where {where}", params).fetchone()[0])


def numeric_stats(
    conn: sqlite3.Connection,
    table: str,
    column: str,
    time_range: TimeRange | None = None,
) -> dict[str, Any]:
    where, params = time_range_where(time_range)
    row = conn.execute(
        f"select min({column}), max({column}), avg({column}) from {table} where {where}",
        params,
    ).fetchone()
    return {
        "min": round_float(row[0]),
        "max": round_float(row[1]),
        "avg": round_float(row[2]),
    }


def first_crossing(
    conn: sqlite3.Connection,
    where_clause: str,
    time_range: TimeRange | None = None,
) -> dict[str, Any] | None:
    time_where, params = time_range_where(time_range)
    row = conn.execute(
        (
            "select Time, VBUS, IBUS, CC1, CC2 from pd_chart "
            f"where {where_clause} and {time_where} order by Time limit 1"
        ),
        params,
    ).fetchone()
    if not row:
        return None
    return {
        "time_s": round_float(row[0]),
        "vbus_v": round_float(row[1]),
        "ibus_a": round_float(row[2]),
        "cc1_v": round_float(row[3]),
        "cc2_v": round_float(row[4]),
    }


def window_stats(
    conn: sqlite3.Connection,
    start_s: float,
    end_s: float,
    label_end_s: float | None = None,
) -> dict[str, Any]:
    row = conn.execute(
        (
            "select count(*), min(VBUS), max(VBUS), avg(VBUS), "
            "min(IBUS), max(IBUS), avg(IBUS), avg(CC1), avg(CC2) "
            "from pd_chart where Time >= ? and Time < ?"
        ),
        (start_s, end_s),
    ).fetchone()
    return {
        "start_s": start_s,
        "end_s": label_end_s if label_end_s is not None else end_s,
        "count": row[0],
        "vbus_v": {
            "min": round_float(row[1]),
            "max": round_float(row[2]),
            "avg": round_float(row[3]),
        },
        "ibus_a": {
            "min": round_float(row[4]),
            "max": round_float(row[5]),
            "avg": round_float(row[6]),
        },
        "cc1_v_avg": round_float(row[7]),
        "cc2_v_avg": round_float(row[8]),
    }


def chart_window_ranges(
    time_min: float | None,
    time_max: float | None,
    time_range: TimeRange | None,
) -> list[tuple[float, float, float | None]]:
    if time_min is None or time_max is None:
        return []

    if time_range is None:
        fixed_windows = [
            (0.0, 4.0, None),
            (4.0, 4.2, None),
            (4.2, 4.4, None),
            (4.4, 5.0, None),
            (5.0, 7.0, None),
            (7.0, 9.0, None),
            (9.0, 20.0, None),
            (20.0, 40.0, None),
        ]
        windows: list[tuple[float, float, float | None]] = []
        for start, end, _ in fixed_windows:
            if start > time_max or end < time_min:
                continue
            query_end = min(end, time_max + 0.001)
            label_end = min(end, time_max)
            windows.append((start, query_end, label_end))
        if time_max > 40.0:
            windows.append((40.0, time_max + 0.001, time_max))
        return windows

    start_s, end_s = time_range
    window_start = time_min if start_s is None else max(start_s, time_min)
    window_end = time_max if end_s is None else min(end_s, time_max)
    if window_end < window_start:
        return []
    if window_end == window_start:
        return [(window_start, window_end + 0.001, window_end)]

    duration = window_end - window_start
    bucket_count = min(12, max(1, math.ceil(duration / 5.0)))
    bucket_width = duration / bucket_count
    windows: list[tuple[float, float, float | None]] = []
    for index in range(bucket_count):
        start = window_start + (bucket_width * index)
        end = window_start + (bucket_width * (index + 1))
        if index == bucket_count - 1:
            windows.append((start, end + 0.001, window_end))
        else:
            windows.append((start, end, None))
    return windows


def load_chart_samples(
    conn: sqlite3.Connection,
    time_range: TimeRange | None = None,
) -> list[tuple[int, float, float, float, float, float]]:
    if not table_exists(conn, "pd_chart"):
        return []

    where, params = time_range_where(time_range)
    rows = conn.execute(
        f"select Time, VBUS, IBUS, CC1, CC2 from pd_chart where {where} order by Time, rowid",
        params,
    ).fetchall()
    return [
        (
            index,
            float(time_s),
            float(vbus),
            float(ibus),
            float(cc1),
            float(cc2),
        )
        for index, (time_s, vbus, ibus, cc1, cc2) in enumerate(rows, start=1)
    ]


def chart_point(
    sample: tuple[int, float, float, float, float, float],
    value_index: int,
    unit: str,
) -> dict[str, Any]:
    return {
        "sample_index": sample[0],
        "raw_csv_line": sample[0] + 1,
        "time_s": round_float(sample[1]),
        "value": round_float(sample[value_index]),
        "unit": unit,
    }


def channel_basic_stats(
    samples: list[tuple[int, float, float, float, float, float]],
    value_index: int,
) -> dict[str, Any]:
    values = [sample[value_index] for sample in samples]
    min_sample = min(samples, key=lambda sample: sample[value_index])
    max_sample = max(samples, key=lambda sample: sample[value_index])
    return {
        "min": round_float(min(values)),
        "max": round_float(max(values)),
        "avg": round_float(statistics.fmean(values)),
        "median": round_float(statistics.median(values)),
        "min_point": chart_point(min_sample, value_index, ""),
        "max_point": chart_point(max_sample, value_index, ""),
    }


def threshold_crossing_points(
    samples: list[tuple[int, float, float, float, float, float]],
    value_index: int,
    unit: str,
    thresholds: list[float],
) -> list[dict[str, Any]]:
    crossings: list[dict[str, Any]] = []
    if not samples:
        return crossings

    for threshold in thresholds:
        initial_value = samples[0][value_index]
        first_up: dict[str, Any] | None = None
        first_down: dict[str, Any] | None = None

        if initial_value >= threshold:
            first_up = {
                "threshold": threshold,
                "direction": "initial_at_or_above",
                "point": chart_point(samples[0], value_index, unit),
            }

        for previous, current in zip(samples, samples[1:]):
            previous_value = previous[value_index]
            current_value = current[value_index]
            if first_up is None and previous_value < threshold <= current_value:
                first_up = {
                    "threshold": threshold,
                    "direction": "up",
                    "previous_point": chart_point(previous, value_index, unit),
                    "point": chart_point(current, value_index, unit),
                }
            if first_down is None and previous_value > threshold >= current_value:
                first_down = {
                    "threshold": threshold,
                    "direction": "down",
                    "previous_point": chart_point(previous, value_index, unit),
                    "point": chart_point(current, value_index, unit),
                }
            if first_up is not None and first_down is not None:
                break

        if first_up is not None:
            crossings.append(first_up)
        if first_down is not None:
            crossings.append(first_down)

    return crossings


def simplify_series_by_value_error(
    samples: list[tuple[int, float, float, float, float, float]],
    value_index: int,
    base_epsilon: float,
    max_points: int,
) -> tuple[list[int], float]:
    if len(samples) <= 2:
        return list(range(len(samples))), base_epsilon

    times = [sample[1] for sample in samples]
    values = [sample[value_index] for sample in samples]

    def run(epsilon: float) -> list[int]:
        keep = {0, len(samples) - 1}
        stack = [(0, len(samples) - 1)]
        while stack:
            start, end = stack.pop()
            if end <= start + 1:
                continue

            start_time = times[start]
            end_time = times[end]
            start_value = values[start]
            end_value = values[end]
            duration = end_time - start_time
            max_error = -1.0
            max_index = None

            for index in range(start + 1, end):
                if duration == 0:
                    expected = start_value
                else:
                    ratio = (times[index] - start_time) / duration
                    expected = start_value + (end_value - start_value) * ratio
                error = abs(values[index] - expected)
                if error > max_error:
                    max_error = error
                    max_index = index

            if max_index is not None and max_error > epsilon:
                keep.add(max_index)
                stack.append((start, max_index))
                stack.append((max_index, end))

        return sorted(keep)

    epsilon = base_epsilon
    indices = run(epsilon)
    for _ in range(12):
        if len(indices) <= max_points:
            break
        epsilon *= 1.35
        indices = run(epsilon)

    if len(indices) > max_points:
        # Preserve endpoints and spread the remaining points across the whole
        # capture. The enlarged epsilon should normally keep this unused.
        step = (len(indices) - 1) / float(max_points - 1)
        indices = [indices[round(position * step)] for position in range(max_points)]
        indices[0] = 0
        indices[-1] = len(samples) - 1

    return sorted(set(indices)), epsilon


def largest_window_changes(
    samples: list[tuple[int, float, float, float, float, float]],
    value_index: int,
    unit: str,
    window_s: float = 1.0,
    top_n: int = 10,
    min_gap_s: float = 2.0,
) -> list[dict[str, Any]]:
    if len(samples) < 2:
        return []

    candidates: list[dict[str, Any]] = []
    end = 0
    for start, sample in enumerate(samples):
        target_time = sample[1] + window_s
        while end + 1 < len(samples) and samples[end][1] < target_time:
            end += 1
        if end <= start:
            continue
        delta = samples[end][value_index] - sample[value_index]
        candidates.append(
            {
                "score": abs(delta),
                "start_point": chart_point(sample, value_index, unit),
                "end_point": chart_point(samples[end], value_index, unit),
                "duration_s": round_float(samples[end][1] - sample[1]),
                "delta": round_float(delta),
                "rate_per_s": round_float(delta / (samples[end][1] - sample[1]))
                if samples[end][1] != sample[1]
                else None,
                "unit": unit,
            }
        )

    selected: list[dict[str, Any]] = []
    for candidate in sorted(candidates, key=lambda item: item["score"], reverse=True):
        midpoint = (
            candidate["start_point"]["time_s"] + candidate["end_point"]["time_s"]
        ) / 2.0
        if any(
            abs(
                midpoint
                - (
                    existing["start_point"]["time_s"]
                    + existing["end_point"]["time_s"]
                )
                / 2.0
            )
            < min_gap_s
            for existing in selected
        ):
            continue
        candidate.pop("score", None)
        selected.append(candidate)
        if len(selected) >= top_n:
            break

    return selected


def adaptive_curve_points(
    samples: list[tuple[int, float, float, float, float, float]],
    value_index: int,
    unit: str,
    epsilon: float,
    max_points: int,
) -> dict[str, Any]:
    indices, used_epsilon = simplify_series_by_value_error(
        samples, value_index, epsilon, max_points
    )
    points = [chart_point(samples[index], value_index, unit) for index in indices]
    for previous, current in zip(points, points[1:]):
        current["delta_from_previous"] = round_float(current["value"] - previous["value"])
        duration = current["time_s"] - previous["time_s"]
        current["seconds_from_previous"] = round_float(duration)
        current["rate_from_previous_per_s"] = (
            round_float(current["delta_from_previous"] / duration) if duration else None
        )
    return {
        "method": "value-error Douglas-Peucker on time/value series",
        "requested_max_points": max_points,
        "point_count": len(points),
        "epsilon_used": round_float(used_epsilon),
        "points": points,
    }


def load_curve_index(
    conn: sqlite3.Connection,
    raw_csv_path: Path | None,
    max_points_per_channel: int,
    time_range: TimeRange | None = None,
) -> dict[str, Any] | None:
    samples = load_chart_samples(conn, time_range)
    if not samples:
        return None

    times = [sample[1] for sample in samples]
    intervals = [b - a for a, b in zip(times, times[1:]) if b >= a]
    index: dict[str, Any] = {
        "purpose": (
            "Full pd_chart samples are in the raw CSV. This index keeps only "
            "high-signal curve nodes so Codex can locate regions precisely."
        ),
        "raw_csv": {
            "path": str(raw_csv_path) if raw_csv_path else None,
            "columns": ["sample_index", "time_s", "vbus_v", "ibus_a", "cc1_v", "cc2_v"],
            "line_mapping": "raw_csv_line = sample_index + 1 because line 1 is the CSV header",
        },
        "sample_count": len(samples),
        "time_filter": time_range_metadata(time_range),
        "time_s": {
            "min": round_float(min(times)),
            "max": round_float(max(times)),
            "duration": round_float(max(times) - min(times)),
        },
        "sample_interval_s": {
            "median": round_float(statistics.median(intervals), 6) if intervals else None,
            "min": round_float(min(intervals), 6) if intervals else None,
            "max": round_float(max(intervals), 6) if intervals else None,
        },
        "channels": {},
        "high_signal_timeline": [],
    }

    timeline: list[dict[str, Any]] = []
    for name, config in CHART_CHANNELS.items():
        value_index = int(config["tuple_index"])
        unit = str(config["unit"])
        stats = channel_basic_stats(samples, value_index)
        stats["min_point"]["unit"] = unit
        stats["max_point"]["unit"] = unit
        crossings = threshold_crossing_points(
            samples,
            value_index,
            unit,
            list(config["thresholds"]),
        )
        adaptive = adaptive_curve_points(
            samples,
            value_index,
            unit,
            float(config["epsilon"]),
            max_points_per_channel,
        )
        changes = largest_window_changes(samples, value_index, unit)

        index["channels"][name] = {
            "unit": unit,
            "stats": stats,
            "threshold_crossings": crossings,
            "largest_1s_changes": changes,
            "adaptive_curve": adaptive,
        }

        timeline.append(
            {
                "time_s": stats["min_point"]["time_s"],
                "channel": name,
                "kind": "minimum",
                "sample_index": stats["min_point"]["sample_index"],
                "raw_csv_line": stats["min_point"]["raw_csv_line"],
                "value": stats["min_point"]["value"],
                "unit": unit,
            }
        )
        timeline.append(
            {
                "time_s": stats["max_point"]["time_s"],
                "channel": name,
                "kind": "maximum",
                "sample_index": stats["max_point"]["sample_index"],
                "raw_csv_line": stats["max_point"]["raw_csv_line"],
                "value": stats["max_point"]["value"],
                "unit": unit,
            }
        )
        for crossing in crossings:
            if crossing["direction"] != "up":
                continue
            point = crossing["point"]
            timeline.append(
                {
                    "time_s": point["time_s"],
                    "channel": name,
                    "kind": f"first_up_cross_{crossing['threshold']}{unit}",
                    "sample_index": point["sample_index"],
                    "raw_csv_line": point["raw_csv_line"],
                    "value": point["value"],
                    "unit": unit,
                }
            )

    timeline.sort(key=lambda item: (item["time_s"], item["channel"], item["kind"]))
    index["high_signal_timeline"] = timeline
    return index


def write_chart_raw_csv(
    conn: sqlite3.Connection,
    path: Path,
    time_range: TimeRange | None = None,
) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    where, params = time_range_where(time_range)
    rows = conn.execute(
        f"select Time, VBUS, IBUS, CC1, CC2 from pd_chart where {where} order by Time, rowid",
        params,
    )
    count = 0
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["sample_index", "time_s", "vbus_v", "ibus_a", "cc1_v", "cc2_v"])
        for count, (time_s, vbus, ibus, cc1, cc2) in enumerate(rows, start=1):
            writer.writerow(
                [
                    count,
                    f"{float(time_s):.6f}",
                    f"{float(vbus):.6f}",
                    f"{float(ibus):.6f}",
                    f"{float(cc1):.6f}",
                    f"{float(cc2):.6f}",
                ]
            )
    return count


def raw_table_mapping(
    conn: sqlite3.Connection,
) -> tuple[str, dict[str, str | None]] | None:
    for table in ("pd_chart", "pd_table"):
        columns = table_columns(conn, table)
        if not columns:
            continue

        mapping = {
            field: find_column(columns, candidates)
            for field, candidates in RAW_FIELD_CANDIDATES.items()
        }
        if mapping["time"] is not None:
            return table, mapping
    return None


def sql_select_or_null(column: str | None, alias: str) -> str:
    if column is None:
        return f"null as {quote_identifier(alias)}"
    return f"{quote_identifier(column)} as {quote_identifier(alias)}"


def raw_number(value: Any) -> Any:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return value


def empty_raw_protocol_fields() -> dict[str, Any]:
    return {
        "source_cap": None,
        "request": None,
        "accept": None,
        "ps_rdy": None,
    }


def raw_record(
    timestamp_s: Any,
    vbus_v: Any = None,
    ibus_a: Any = None,
    cc_v: Any = None,
    cc1_v: Any = None,
    cc2_v: Any = None,
    dp_v: Any = None,
    dm_v: Any = None,
    dpdm_v: Any = None,
) -> dict[str, Any]:
    record = {
        "timestamp_s": raw_number(timestamp_s),
        "vbus_v": raw_number(vbus_v),
        "ibus_a": raw_number(ibus_a),
        "cc": {
            "cc_v": raw_number(cc_v),
            "cc1_v": raw_number(cc1_v),
            "cc2_v": raw_number(cc2_v),
        },
        "dpdm": {
            "dp_v": raw_number(dp_v),
            "dm_v": raw_number(dm_v),
            "dpdm_v": raw_number(dpdm_v),
        },
    }
    record.update(empty_raw_protocol_fields())
    return record


def raw_time_key(timestamp_s: Any) -> int:
    return int(round(float(timestamp_s) * 1000.0))


def raw_packet_marker(packet: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    pd = packet.get("pd") or {}
    decoded = packet.get("decoded") or {}
    name = pd.get("message_name")
    marker: dict[str, Any] = {
        "time_s": packet.get("time_s"),
        "packet_index": packet.get("index"),
        "rowid": packet.get("rowid"),
        "summary": decoded.get("summary") or name,
        "header_hex": pd.get("header_hex"),
    }

    if name in {"Source_Capabilities", "EPR_Source_Capabilities"}:
        marker["pdos"] = decoded.get("pdos") or []
        return "source_cap", marker
    if name in {"Request", "EPR_Request"}:
        request = decoded.get("request") or {}
        marker["request"] = request
        return "request", marker
    if name == "Accept":
        return "accept", marker
    if name == "PS_RDY":
        return "ps_rdy", marker
    return None


def merge_raw_packet_markers(
    records_by_time: dict[int, dict[str, Any]],
    packets: list[dict[str, Any]],
) -> None:
    for packet in packets:
        marker = raw_packet_marker(packet)
        if marker is None:
            continue
        field, value = marker
        key = raw_time_key(packet["time_s"])
        if key not in records_by_time:
            records_by_time[key] = raw_record(
                packet.get("time_s"),
                packet.get("vbus_v"),
                packet.get("ibus_a"),
            )

        existing = records_by_time[key].get(field)
        if existing is None:
            records_by_time[key][field] = value
        elif isinstance(existing, list):
            existing.append(value)
        else:
            records_by_time[key][field] = [existing, value]


def load_raw_records(
    db_path: Path,
    time_range: TimeRange | None = None,
) -> list[dict[str, Any]]:
    conn = connect_read_only(db_path)
    try:
        source = raw_table_mapping(conn)
        if source is None:
            return []
        table, mapping = source
        time_column = mapping["time"]
        if time_column is None:
            return []

        field_order = ["time", "vbus", "ibus", "cc", "cc1", "cc2", "dp", "dm", "dpdm"]
        select_sql = ", ".join(
            sql_select_or_null(mapping.get(field), field) for field in field_order
        )
        where, params = time_range_where(time_range, quote_identifier(time_column))
        rows = conn.execute(
            (
                f"select {select_sql} from {quote_identifier(table)} "
                f"where {where} order by {quote_identifier(time_column)}, rowid"
            ),
            params,
        ).fetchall()

        records: list[dict[str, Any]] = []
        records_by_time: dict[int, dict[str, Any]] = {}
        for row in rows:
            values = dict(zip(field_order, row))
            record = raw_record(
                values["time"],
                values["vbus"],
                values["ibus"],
                values["cc"],
                values["cc1"],
                values["cc2"],
                values["dp"],
                values["dm"],
                values["dpdm"],
            )
            records.append(record)
            records_by_time.setdefault(raw_time_key(values["time"]), record)

        merge_raw_packet_markers(records_by_time, decode_packets(conn, time_range))
        existing_record_ids = {id(record) for record in records}
        for record in records_by_time.values():
            if id(record) not in existing_record_ids:
                records.append(record)

        return [
            record
            for record in sorted(
                records,
                key=lambda item: (
                    item["timestamp_s"]
                    if item["timestamp_s"] is not None
                    else float("inf")
                ),
            )
        ]
    finally:
        conn.close()


def render_curve_index_markdown(curve_index: dict[str, Any]) -> str:
    lines: list[str] = []
    raw_csv = curve_index["raw_csv"]
    lines.append("# PD Chart Curve Index")
    lines.append("")
    lines.append("## How To Read")
    lines.append("")
    lines.append(f"- Full raw samples: `{raw_csv.get('path')}`")
    lines.append("- CSV columns: `sample_index,time_s,vbus_v,ibus_a,cc1_v,cc2_v`")
    lines.append("- CSV line mapping: `raw_csv_line = sample_index + 1`")
    lines.append("- Use this file first; open the raw CSV only around listed line numbers.")
    lines.append("")
    lines.append("## Capture")
    lines.append("")
    lines.append(f"- Samples: {curve_index['sample_count']}")
    lines.append(
        (
            f"- Time span: {format_num(curve_index['time_s']['min'])}s to "
            f"{format_num(curve_index['time_s']['max'])}s "
            f"({format_num(curve_index['time_s']['duration'])}s)"
        )
    )
    time_filter = curve_index.get("time_filter") or {}
    if time_filter.get("enabled"):
        lines.append(f"- Time filter: {time_range_label((time_filter.get('start_time_s'), time_filter.get('end_time_s')))}")
    interval = curve_index["sample_interval_s"]
    lines.append(
        (
            f"- Sample interval median/min/max: {format_num(interval['median'], 6)}/"
            f"{format_num(interval['min'], 6)}/{format_num(interval['max'], 6)}s"
        )
    )
    lines.append("")
    lines.append("## High-Signal Timeline")
    lines.append("")
    lines.append("| t(s) | Channel | Event | Value | sample_index | raw_csv_line |")
    lines.append("|---:|---|---|---:|---:|---:|")
    for event in curve_index["high_signal_timeline"]:
        lines.append(
            (
                f"| {format_num(event['time_s'], 3)} | {event['channel']} | "
                f"{event['kind']} | {format_num(event['value'], 3)} {event['unit']} | "
                f"{event['sample_index']} | {event['raw_csv_line']} |"
            )
        )

    for channel_name, channel in curve_index["channels"].items():
        unit = channel["unit"]
        stats = channel["stats"]
        lines.append("")
        lines.append(f"## {channel_name}")
        lines.append("")
        lines.append(
            (
                f"- Min/median/avg/max: {format_num(stats['min'], 4)}/"
                f"{format_num(stats['median'], 4)}/"
                f"{format_num(stats['avg'], 4)}/"
                f"{format_num(stats['max'], 4)} {unit}"
            )
        )
        lines.append(
            (
                f"- Min point: t={format_num(stats['min_point']['time_s'])}s, "
                f"sample={stats['min_point']['sample_index']}, "
                f"line={stats['min_point']['raw_csv_line']}"
            )
        )
        lines.append(
            (
                f"- Max point: t={format_num(stats['max_point']['time_s'])}s, "
                f"sample={stats['max_point']['sample_index']}, "
                f"line={stats['max_point']['raw_csv_line']}"
            )
        )
        adaptive = channel["adaptive_curve"]
        lines.append(
            (
                f"- Adaptive curve points: {adaptive['point_count']} "
                f"(epsilon={format_num(adaptive['epsilon_used'], 5)} {unit}); "
                "`*.chart.events.json` contains the full point list."
            )
        )
        lines.append("")
        lines.append("### Threshold Crossings")
        lines.append("")
        lines.append("| Direction | Threshold | t(s) | Value | sample_index | raw_csv_line |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for crossing in channel["threshold_crossings"]:
            point = crossing["point"]
            lines.append(
                (
                    f"| {crossing['direction']} | {format_num(crossing['threshold'], 4)} {unit} | "
                    f"{format_num(point['time_s'], 3)} | {format_num(point['value'], 4)} | "
                    f"{point['sample_index']} | {point['raw_csv_line']} |"
                )
            )
        lines.append("")
        lines.append("### Largest 1s Changes")
        lines.append("")
        lines.append("| Start t(s) | End t(s) | Delta | Rate/s | CSV lines |")
        lines.append("|---:|---:|---:|---:|---|")
        for change in channel["largest_1s_changes"]:
            start = change["start_point"]
            end = change["end_point"]
            lines.append(
                (
                    f"| {format_num(start['time_s'], 3)} | {format_num(end['time_s'], 3)} | "
                    f"{format_num(change['delta'], 4)} {unit} | "
                    f"{format_num(change['rate_per_s'], 4)} {unit}/s | "
                    f"{start['raw_csv_line']}-{end['raw_csv_line']} |"
                )
            )

    lines.append("")
    lines.append("## Files")
    lines.append("")
    if time_filter.get("enabled"):
        lines.append("- `*.chart.raw.csv`: filtered `pd_chart` samples in the selected time range.")
    else:
        lines.append("- `*.chart.raw.csv`: every original `pd_chart` sample.")
    lines.append("- `*.chart.index.md`: this compact navigation report.")
    lines.append("- `*.chart.events.json`: structured events plus adaptive curve points.")
    lines.append("")
    return "\n".join(lines)


def chart_summary(
    conn: sqlite3.Connection,
    last_packet_time: float | None,
    time_range: TimeRange | None = None,
) -> dict[str, Any] | None:
    if not table_exists(conn, "pd_chart"):
        return None

    where, params = time_range_where(time_range)
    time_rows = conn.execute(
        f"select Time from pd_chart where {where} order by Time, rowid",
        params,
    ).fetchall()
    times = [float(row[0]) for row in time_rows]
    intervals = [b - a for a, b in zip(times, times[1:]) if b >= a]

    thresholds = {
        "vbus_gt_4_5v": "VBUS > 4.5",
        "vbus_gt_8v": "VBUS > 8",
        "vbus_gt_9v": "VBUS > 9",
        "ibus_gt_0_1a": "IBUS > 0.1",
        "ibus_gt_1a": "IBUS > 1",
        "ibus_gt_2a": "IBUS > 2",
        "ibus_gt_2_5a": "IBUS > 2.5",
        "ibus_gt_2_9a": "IBUS > 2.9",
    }

    time_stats = numeric_stats(conn, "pd_chart", "Time", time_range)
    time_min = float(time_stats["min"]) if time_stats["min"] is not None else None
    time_max = float(time_stats["max"]) if time_stats["max"] is not None else None

    summary: dict[str, Any] = {
        "row_count": len(times),
        "time_filter": time_range_metadata(time_range),
        "time_s": time_stats,
        "vbus_v": numeric_stats(conn, "pd_chart", "VBUS", time_range),
        "ibus_a": numeric_stats(conn, "pd_chart", "IBUS", time_range),
        "cc1_v": numeric_stats(conn, "pd_chart", "CC1", time_range),
        "cc2_v": numeric_stats(conn, "pd_chart", "CC2", time_range),
        "sample_interval_s": {
            "median": round_float(statistics.median(intervals), 6) if intervals else None,
            "min": round_float(min(intervals), 6) if intervals else None,
            "max": round_float(max(intervals), 6) if intervals else None,
        },
        "first_threshold_crossings": {
            key: first_crossing(conn, expr, time_range) for key, expr in thresholds.items()
        },
        "windows": [
            window_stats(conn, start_s, end_s, label_end_s=label_end_s)
            for start_s, end_s, label_end_s in chart_window_ranges(
                time_min,
                time_max,
                time_range,
            )
        ],
    }

    if last_packet_time is not None:
        post: dict[str, Any] = {}
        time_where, time_params = time_range_where(time_range)
        for key, expr in thresholds.items():
            row = conn.execute(
                (
                    "select Time, VBUS, IBUS, CC1, CC2 from pd_chart "
                    f"where Time > ? and {expr} and {time_where} order by Time limit 1"
                ),
                [last_packet_time, *time_params],
            ).fetchone()
            if row:
                post[key] = {
                    "time_s": round_float(row[0]),
                    "seconds_after_last_packet": round_float(row[0] - last_packet_time),
                    "vbus_v": round_float(row[1]),
                    "ibus_a": round_float(row[2]),
                    "cc1_v": round_float(row[3]),
                    "cc2_v": round_float(row[4]),
                }
            else:
                post[key] = None
        summary["first_threshold_crossings_after_last_packet"] = post

    return summary


def decode_packets(
    conn: sqlite3.Connection,
    time_range: TimeRange | None = None,
    *,
    exact_packet_times: bool = False,
) -> list[dict[str, Any]]:
    if not table_exists(conn, "pd_table"):
        return []

    params: list[float] = []
    query = "select rowid, Time, Vbus, Ibus, Raw from pd_table"
    if time_range is not None and time_range[1] is not None:
        query += " where Time <= ?"
        params.append(time_range[1])
    query += " order by Time, rowid"
    rows = conn.execute(
        query,
        params,
    ).fetchall()
    packets: list[dict[str, Any]] = []
    source_pdos: list[dict[str, Any]] | None = None
    previous_time: float | None = None
    extended_assembler = ExtendedMessageAssembler()

    for rowid, time_s, vbus, ibus, raw in rows:
        row_time = float(time_s)
        raw_bytes = bytes(raw)
        frame = decode_frame(raw_bytes)
        payload = raw_bytes[6:] if len(raw_bytes) >= 6 else b""
        header = decode_pd_header(payload)
        decoded, source_pdos = annotate_packet(payload, header, source_pdos)
        reassembly = extended_assembler.add(header)
        if reassembly is not None:
            decoded["extended_reassembly"] = reassembly
            if reassembly.get("complete") and reassembly.get("data_hex") is not None:
                complete_data = bytes.fromhex(str(reassembly["data_hex"]))
                complete_decoded = decode_complete_extended_message(header or {}, complete_data)
                decoded["complete_extended"] = complete_decoded
                decoded["summary"] = complete_decoded.get("summary")
                for field in ("pdos", "extended_control"):
                    if field in complete_decoded:
                        decoded[field] = complete_decoded[field]
                if (
                    (header or {}).get("message_name") == "EPR_Source_Capabilities"
                    and complete_decoded.get("pdos")
                ):
                    source_pdos = complete_decoded["pdos"]
            elif reassembly.get("status") == "chunk_requested":
                decoded["summary"] = (
                    f"{(header or {}).get('message_name', 'Extended')}: "
                    f"request chunk {reassembly.get('requested_chunk_number')}"
                )
            elif (header or {}).get("extended"):
                decoded["summary"] = (
                    f"{(header or {}).get('message_name', 'Extended')} "
                    f"chunk {(header or {}).get('extended_header', {}).get('chunk_number', 0)} "
                    f"({reassembly.get('assembled_data_len', 0)}/"
                    f"{reassembly.get('data_size', 0)}B assembled)"
                )

        if not time_range_contains(row_time, time_range):
            continue

        packet: dict[str, Any] = {
            "index": len(packets) + 1,
            "rowid": rowid,
            "time_s": row_time if exact_packet_times else round_float(row_time),
            "delta_ms_from_previous": (
                round_float((row_time - previous_time) * 1000.0, 3)
                if previous_time is not None
                else None
            ),
            "vbus_v": round_float(vbus),
            "ibus_a": round_float(ibus),
            "frame": frame,
            "pd": header,
            "decoded": decoded,
        }

        if frame.get("capture_time_ms") is not None:
            packet["table_time_vs_frame_ms_delta"] = round_float(
                (row_time * 1000.0) - float(frame["capture_time_ms"]),
                3,
            )

        packets.append(packet)
        previous_time = row_time

    return packets


def load_analysis(
    db_path: Path, time_range: TimeRange | None = None, *, exact_packet_times: bool = False
) -> dict[str, Any]:
    conn = connect_read_only(db_path)
    try:
        tables = {
            "pd_chart": table_count(conn, "pd_chart"),
            "pd_table": table_count(conn, "pd_table"),
            "pd_table_key": table_count(conn, "pd_table_key"),
        }
        matching_rows = None
        if time_range is not None:
            matching_rows = {
                "pd_chart": table_count_in_time_range(conn, "pd_chart", time_range),
                "pd_table": table_count_in_time_range(conn, "pd_table", time_range),
            }
        packets = decode_packets(conn, time_range, exact_packet_times=exact_packet_times)
        last_packet_time = packets[-1]["time_s"] if packets else None
        first_packet_time = packets[0]["time_s"] if packets else None
        packet_messages: dict[str, int] = {}
        for packet in packets:
            pd = packet.get("pd") or {}
            name = pd.get("message_name") or "Non_PD_or_unknown"
            packet_messages[name] = packet_messages.get(name, 0) + 1

        analysis = {
            "database": {
                "path": str(db_path),
                "size_bytes": db_path.stat().st_size,
                "tables": tables,
            },
            "time_filter": time_range_metadata(time_range, matching_rows),
            "capture_summary": {
                "packet_count": len(packets),
                "first_packet_time_s": first_packet_time,
                "last_packet_time_s": last_packet_time,
                "pd_message_counts": packet_messages,
            },
            "chart_summary": chart_summary(conn, last_packet_time, time_range),
            "packets": packets,
        }
        analysis["codex_notes"] = build_codex_notes(analysis)
        return analysis
    finally:
        conn.close()


def format_num(value: Any, digits: int = 3) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.{digits}f}".rstrip("0").rstrip(".")
    return str(value)


def packet_summary(packet: dict[str, Any]) -> str:
    pd = packet.get("pd")
    if not pd:
        return "Analyzer event / no PD payload"
    decoded = packet.get("decoded") or {}
    summary = decoded.get("summary")
    if summary:
        return str(summary)
    return str(pd.get("message_name", "Unknown"))


def build_codex_notes(analysis: dict[str, Any]) -> list[str]:
    notes: list[str] = []
    chart = analysis.get("chart_summary") or {}
    packets = analysis.get("packets") or []
    time_filter = analysis.get("time_filter") or {}

    if time_filter.get("enabled"):
        matching_rows = time_filter.get("matching_rows") or {}
        notes.append(
            (
                f"Time filter enabled: {time_range_label((time_filter.get('start_time_s'), time_filter.get('end_time_s')))}; "
                f"matched {matching_rows.get('pd_table', 0)} pd_table rows and "
                f"{matching_rows.get('pd_chart', 0)} pd_chart rows."
            )
        )

    if packets:
        notes.append(
            (
                f"Protocol packets occupy {format_num(packets[0]['time_s'])}s to "
                f"{format_num(packets[-1]['time_s'])}s; later analog behavior is in pd_chart."
            )
        )

    source_caps = [
        packet
        for packet in packets
        if (packet.get("pd") or {}).get("message_name")
        in {"Source_Capabilities", "EPR_Source_Capabilities"}
        and (packet.get("decoded") or {}).get("pdos")
    ]
    if source_caps:
        pdos = ((source_caps[0].get("decoded") or {}).get("pdos")) or []
        notes.append(
            "Source capabilities: "
            + "; ".join(pdo.get("summary", pdo["raw"]) for pdo in pdos)
            + "."
        )

    requests = [
        packet
        for packet in packets
        if (packet.get("pd") or {}).get("message_name") in {"Request", "EPR_Request"}
    ]
    if requests:
        request = ((requests[0].get("decoded") or {}).get("request")) or {}
        notes.append(f"Sink request decoded as: {request.get('summary', 'unknown request')}.")
        if request.get("object_position") == 1:
            notes.append(
                (
                    "Inference: the visible standard PD contract stays on PDO1 "
                    "(5V/3A); the later 8-9V rise is not caused by a standard "
                    "fixed-voltage PD Request in pd_table."
                )
            )

    identity_packets = []
    for packet in packets:
        vdm = ((packet.get("decoded") or {}).get("vdm")) or {}
        identity = vdm.get("identity")
        if identity:
            identity_packets.append((packet, identity))
    if identity_packets:
        packet, identity = identity_packets[0]
        notes.append(
            (
                f"Discover Identity ACK appears {len(identity_packets)} time(s); "
                f"first at #{packet['index']} {format_num(packet['time_s'])}s: "
                f"VID {identity.get('usb_vendor_id')} "
                f"({identity.get('usb_vendor_name') or 'unknown'}), "
                f"PID {identity.get('usb_product_id')}, "
                f"bcdDevice {identity.get('bcd_device')}, "
                f"product_type_vdo {identity.get('product_type_vdo_raw')}."
            )
        )

    if chart:
        post = chart.get("first_threshold_crossings_after_last_packet") or {}
        vbus8 = post.get("vbus_gt_8v")
        ibus25 = post.get("ibus_gt_2_5a")
        if vbus8:
            notes.append(
                (
                    "VBUS first exceeds 8V at "
                    f"{format_num(vbus8['time_s'])}s, "
                    f"{format_num(vbus8['seconds_after_last_packet'])}s after the last PD packet."
                )
            )
        if ibus25:
            notes.append(
                (
                    "IBUS first exceeds 2.5A at "
                    f"{format_num(ibus25['time_s'])}s, "
                    f"{format_num(ibus25['seconds_after_last_packet'])}s after the last PD packet."
                )
            )

    vendor_packets = [
        packet
        for packet in packets
        if (packet.get("pd") or {}).get("message_name") == "Vendor_Defined"
    ]
    if vendor_packets:
        summaries = []
        for packet in vendor_packets:
            summaries.append(
                f"#{packet['index']}@{format_num(packet['time_s'])}s {packet_summary(packet)}"
            )
        notes.append("Vendor defined traffic: " + "; ".join(summaries) + ".")

    extended_packets = [
        packet
        for packet in packets
        if (packet.get("pd") or {}).get("message_class") == "extended"
    ]
    if extended_packets:
        summaries = []
        for packet in extended_packets:
            summaries.append(
                f"#{packet['index']}@{format_num(packet['time_s'])}s {packet_summary(packet)}"
            )
        notes.append("Extended PD traffic: " + "; ".join(summaries) + ".")

    return notes


def render_markdown(analysis: dict[str, Any]) -> str:
    lines: list[str] = []
    db = analysis["database"]
    time_filter = analysis.get("time_filter") or {}
    capture = analysis["capture_summary"]
    chart = analysis.get("chart_summary") or {}

    lines.append("# PD SQLite Capture Report")
    lines.append("")
    lines.append("## Database")
    lines.append("")
    lines.append(f"- Path: `{db['path']}`")
    lines.append(f"- Size: {db['size_bytes']} bytes")
    lines.append(f"- Tables: `{json.dumps(db['tables'], ensure_ascii=False)}`")
    if time_filter.get("enabled"):
        lines.append(f"- Time filter: {time_range_label((time_filter.get('start_time_s'), time_filter.get('end_time_s')))}")
        lines.append(
            f"- Time-filtered rows: `{json.dumps(time_filter.get('matching_rows', {}), ensure_ascii=False)}`"
        )
    lines.append("")
    lines.append("## Codex Notes")
    lines.append("")
    for note in analysis.get("codex_notes", []):
        lines.append(f"- {note}")
    lines.append("")
    lines.append("## Capture Summary")
    lines.append("")
    lines.append(f"- PD/analyzer packet rows: {capture['packet_count']}")
    lines.append(
        (
            f"- Packet time span: {format_num(capture['first_packet_time_s'])}s "
            f"to {format_num(capture['last_packet_time_s'])}s"
        )
    )
    lines.append(f"- Message counts: `{json.dumps(capture['pd_message_counts'], ensure_ascii=False)}`")

    if chart:
        lines.append(
            (
                f"- Chart rows: {chart['row_count']}; time span "
                f"{format_num(chart['time_s']['min'])}s to {format_num(chart['time_s']['max'])}s"
            )
        )
        lines.append(
            (
                f"- VBUS min/avg/max: {format_num(chart['vbus_v']['min'])}/"
                f"{format_num(chart['vbus_v']['avg'])}/"
                f"{format_num(chart['vbus_v']['max'])} V"
            )
        )
        lines.append(
            (
                f"- IBUS min/avg/max: {format_num(chart['ibus_a']['min'])}/"
                f"{format_num(chart['ibus_a']['avg'])}/"
                f"{format_num(chart['ibus_a']['max'])} A"
            )
        )

    lines.append("")
    lines.append("## Packet Timeline")
    lines.append("")
    lines.append("| # | t(s) | dt(ms) | VBUS(V) | IBUS(A) | Frame | PD header | Message | Summary |")
    lines.append("|---:|---:|---:|---:|---:|---|---|---|---|")
    for packet in analysis.get("packets", []):
        frame = packet.get("frame") or {}
        pd = packet.get("pd") or {}
        frame_desc = (
            f"{frame.get('frame0_hex', '-')}/tag {frame.get('tag_hex', '-')}/"
            f"{frame.get('payload_len', 0)}B"
        )
        lines.append(
            "| "
            + " | ".join(
                [
                    str(packet["index"]),
                    format_num(packet["time_s"], 3),
                    format_num(packet["delta_ms_from_previous"], 3),
                    format_num(packet["vbus_v"], 3),
                    format_num(packet["ibus_a"], 3),
                    frame_desc,
                    pd.get("header_hex", "-") if pd else "-",
                    pd.get("message_name", "AnalyzerEvent") if pd else "AnalyzerEvent",
                    packet_summary(packet).replace("|", "\\|"),
                ]
            )
            + " |"
        )

    if chart:
        lines.append("")
        lines.append("## Analog Thresholds")
        lines.append("")
        lines.append("| Event | First crossing t(s) | VBUS(V) | IBUS(A) |")
        lines.append("|---|---:|---:|---:|")
        for key, crossing in chart["first_threshold_crossings"].items():
            if not crossing:
                continue
            lines.append(
                (
                    f"| {key} | {format_num(crossing['time_s'], 3)} | "
                    f"{format_num(crossing['vbus_v'], 3)} | {format_num(crossing['ibus_a'], 3)} |"
                )
            )

        lines.append("")
        lines.append("## Analog Windows")
        lines.append("")
        lines.append("| Window(s) | Rows | VBUS avg/min/max(V) | IBUS avg/min/max(A) | CC1 avg(V) | CC2 avg(V) |")
        lines.append("|---|---:|---|---|---:|---:|")
        for window in chart["windows"]:
            lines.append(
                (
                    f"| {format_num(window['start_s'], 1)}-{format_num(window['end_s'], 1)} | "
                    f"{window['count']} | "
                    f"{format_num(window['vbus_v']['avg'])}/"
                    f"{format_num(window['vbus_v']['min'])}/"
                    f"{format_num(window['vbus_v']['max'])} | "
                    f"{format_num(window['ibus_a']['avg'])}/"
                    f"{format_num(window['ibus_a']['min'])}/"
                    f"{format_num(window['ibus_a']['max'])} | "
                    f"{format_num(window['cc1_v_avg'])} | "
                    f"{format_num(window['cc2_v_avg'])} |"
                )
            )

    lines.append("")
    lines.append("## JSON Field Guide")
    lines.append("")
    lines.append("- `packets[].frame` contains the 6-byte analyzer wrapper and raw hex.")
    lines.append("- `packets[].pd` contains decoded USB-PD header fields.")
    lines.append("- `packets[].decoded` contains PDO, RDO, and VDM semantic decoding when known.")
    lines.append("- `chart_summary` is intentionally aggregated so Codex can read it without loading 83k samples.")
    lines.append("- With `--format both`, chart artifacts are also written as `*.chart.raw.csv`, `*.chart.index.md`, and `*.chart.events.json`.")
    lines.append("")
    return "\n".join(lines)


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def find_default_db() -> Path:
    source_dir = Path("source")
    candidates = sorted(source_dir.glob("*.sqlite"))
    if len(candidates) == 1:
        return candidates[0]
    if not candidates:
        raise SystemExit("No .sqlite file found under ./source; pass the database path explicitly.")
    raise SystemExit("Multiple .sqlite files found under ./source; pass the database path explicitly.")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Parse USB-PD analyzer SQLite captures into Markdown or JSON."
    )
    parser.add_argument(
        "database",
        nargs="?",
        type=Path,
        help="SQLite capture path. Defaults to the single .sqlite file under ./source.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "raw", "both"),
        default="markdown",
        help="Output format. raw writes compact sample records only. Default: markdown.",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output file for markdown or json format. Stdout is used when omitted.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("parsed"),
        help="Directory used with --format both. Default: parsed.",
    )
    parser.add_argument(
        "--pretty-json",
        action="store_true",
        help="Pretty-print JSON. Compact JSON is used by default.",
    )
    parser.add_argument(
        "--start-time",
        "--start-s",
        dest="start_time_s",
        type=parse_time_value,
        help=(
            "Inclusive start Time for pd_table and pd_chart filtering. "
            "Accepts seconds, MM:SS.sss, or HH:MM:SS.sss."
        ),
    )
    parser.add_argument(
        "--end-time",
        "--end-s",
        dest="end_time_s",
        type=parse_time_value,
        help=(
            "Inclusive end Time for pd_table and pd_chart filtering. "
            "Accepts seconds, MM:SS.sss, or HH:MM:SS.sss."
        ),
    )
    parser.add_argument(
        "--chart-export",
        choices=("auto", "none", "index", "raw", "all"),
        default="auto",
        help=(
            "Export pd_chart curve artifacts. auto writes all artifacts with "
            "--format both and none otherwise. Default: auto."
        ),
    )
    parser.add_argument(
        "--chart-max-points",
        type=int,
        default=160,
        help="Maximum adaptive curve points per channel in chart events JSON. Default: 160.",
    )
    return parser.parse_args(argv)


def resolved_chart_export_mode(args: argparse.Namespace) -> str:
    if args.chart_export != "auto":
        return str(args.chart_export)
    return "all" if args.format == "both" else "none"


def write_chart_artifacts(
    db_path: Path,
    out_dir: Path,
    stem: str,
    mode: str,
    max_points_per_channel: int,
    json_kwargs: dict[str, Any],
    time_range: TimeRange | None = None,
) -> list[Path]:
    if mode == "none":
        return []

    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    raw_csv_path = out_dir / f"{stem}.chart.raw.csv"
    index_md_path = out_dir / f"{stem}.chart.index.md"
    events_json_path = out_dir / f"{stem}.chart.events.json"

    conn = connect_read_only(db_path)
    try:
        if not table_exists(conn, "pd_chart"):
            return []

        if mode in {"raw", "all"}:
            write_chart_raw_csv(conn, raw_csv_path, time_range)
            written.append(raw_csv_path)

        if mode in {"index", "all"}:
            curve_index = load_curve_index(
                conn,
                raw_csv_path if raw_csv_path.exists() else None,
                max_points_per_channel,
                time_range,
            )
            if curve_index:
                write_text(index_md_path, render_curve_index_markdown(curve_index))
                write_text(events_json_path, json.dumps(curve_index, **json_kwargs))
                written.extend([index_md_path, events_json_path])

        return written
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    db_path = args.database or find_default_db()
    if not db_path.exists():
        raise SystemExit(f"Database not found: {db_path}")
    if args.chart_max_points < 8:
        raise SystemExit("--chart-max-points must be at least 8.")
    try:
        time_range = normalize_time_range(args.start_time_s, args.end_time_s)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    json_kwargs = {
        "ensure_ascii": False,
        "indent": 2 if args.pretty_json else None,
        "separators": None if args.pretty_json else (",", ":"),
    }

    if args.format == "raw":
        raw_text = json.dumps(load_raw_records(db_path, time_range), **json_kwargs)
        if args.output:
            write_text(args.output, raw_text)
        else:
            print(raw_text)
        return 0

    analysis = load_analysis(db_path, time_range)
    json_text = json.dumps(analysis, **json_kwargs)
    markdown_text = render_markdown(analysis)

    if args.format == "both":
        stem = stem_with_time_range(db_path.stem, time_range)
        write_text(args.out_dir / f"{stem}.codex.md", markdown_text)
        write_text(args.out_dir / f"{stem}.codex.json", json_text)
        print(f"Wrote {args.out_dir / f'{stem}.codex.md'}")
        print(f"Wrote {args.out_dir / f'{stem}.codex.json'}")
        for path in write_chart_artifacts(
            db_path,
            args.out_dir,
            stem,
            resolved_chart_export_mode(args),
            args.chart_max_points,
            json_kwargs,
            time_range,
        ):
            print(f"Wrote {path}")
        return 0

    chart_mode = resolved_chart_export_mode(args)
    if chart_mode != "none":
        stem = stem_with_time_range(db_path.stem, time_range)
        for path in write_chart_artifacts(
            db_path,
            args.out_dir,
            stem,
            chart_mode,
            args.chart_max_points,
            json_kwargs,
            time_range,
        ):
            print(f"Wrote {path}", file=sys.stderr)

    output_text = markdown_text if args.format == "markdown" else json_text
    if args.output:
        write_text(args.output, output_text)
    else:
        print(output_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
