from __future__ import annotations

import sqlite3
from pathlib import Path

import parse_pd_sqlite as core


SAMPLE = Path(__file__).resolve().parents[1] / "source" / "pd_EPR.sqlite"


def load_packets() -> list[dict]:
    connection = core.connect_read_only(SAMPLE)
    try:
        return core.decode_packets(connection)
    finally:
        connection.close()


def test_current_sample_has_expected_epr_message_names() -> None:
    analysis = core.load_analysis(SAMPLE)
    assert analysis["capture_summary"]["pd_message_counts"] == {
        "Extended_Control": 42,
        "GoodCRC": 62,
        "Soft_Reset": 2,
        "Accept": 4,
        "EPR_Source_Capabilities": 9,
        "EPR_Request": 2,
        "PS_RDY": 2,
        "Not_Supported": 1,
    }


def test_extended_control_messages_are_decoded() -> None:
    packets = load_packets()
    assert packets[0]["decoded"]["extended_control"]["type"] == "EPR_Keep_Alive"
    assert packets[2]["decoded"]["extended_control"]["type"] == "EPR_Keep_Alive_Ack"
    assert packets[0]["decoded"]["extended_reassembly"]["complete"] is True


def test_chunked_epr_source_capabilities_are_reassembled() -> None:
    packets = load_packets()
    first_chunk = packets[28]
    request_chunk = packets[30]
    final_chunk = packets[32]

    assert first_chunk["decoded"]["extended_reassembly"]["status"] == "partial"
    assert first_chunk["decoded"]["extended_reassembly"]["assembled_data_len"] == 26
    assert request_chunk["decoded"]["extended_reassembly"] == {
        "status": "chunk_requested",
        "complete": False,
        "requested_chunk_number": 1,
        "data_size": 0,
    }
    assert final_chunk["decoded"]["extended_reassembly"]["complete"] is True
    assert final_chunk["decoded"]["complete_extended"]["data_len"] == 32
    assert len(final_chunk["decoded"]["pdos"]) == 8


def test_epr_avs_capability_and_epr_request_are_decoded() -> None:
    packets = load_packets()
    capabilities = packets[84]["decoded"]["pdos"]
    avs = capabilities[8]
    assert avs["apdo_type"] == "EPR Adjustable Voltage Supply"
    assert avs["min_voltage_v"] == 15.0
    assert avs["max_voltage_v"] == 28.0
    assert avs["pdp_w"] == 140.0

    request = packets[98]["decoded"]["epr_request"]
    assert request["valid_object_count"] is True
    assert request["request"]["object_position"] == 1
    assert request["copied_pdo_matches_advertised"] is True


def test_chunk_payload_length_excludes_padding() -> None:
    # 29 bytes are carried as 26 bytes in chunk 0 and 3 bytes + 3 padding
    # bytes in chunk 1. The parser must not treat padding as message data.
    payload = bytes.fromhex("91 90 1d 88 aa bb cc 00 00 00")
    decoded = core.decode_pd_header(payload)
    assert decoded is not None
    assert decoded["extended_header"]["data_size"] == 29
    assert decoded["extended_header"]["chunk_number"] == 1
    assert decoded["extended_data_hex"] == "aa bb cc"
    assert decoded["extended_padding_hex"] == "00 00 00"
    assert decoded["extended_chunk_data_size_satisfied"] is True


def test_default_chart_windows_do_not_reverse_for_short_capture() -> None:
    windows = core.chart_window_ranges(0.195, 8.094, None)
    assert windows[-1][0] == 7.0
    assert windows[-1][2] == 8.094
    assert all(start <= end for start, end, _ in windows)


def test_read_only_connection_rejects_writes() -> None:
    connection = core.connect_read_only(SAMPLE)
    try:
        try:
            connection.execute("create table forbidden(value integer)")
        except sqlite3.OperationalError as exc:
            assert "readonly" in str(exc).lower() or "query only" in str(exc).lower()
        else:
            raise AssertionError("read-only connection unexpectedly accepted a write")
    finally:
        connection.close()

