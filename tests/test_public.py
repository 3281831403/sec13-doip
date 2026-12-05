"""Public smoke tests for the DoIP session gate."""

from __future__ import annotations

import pytest

from doip import (
    ACTIVATION_TYPES,
    ENTITY_RANGE,
    MAX_DATA,
    PAYLOAD_TYPES,
    STAGES,
    TESTER_RANGE,
    assemble_message,
    evaluate_session,
    normalize_address,
    normalize_vin,
    parse_activation,
    parse_announcement,
    parse_message,
    profile,
    run_doip_session,
)

VIN = "1HGCM82633A004352"
ANNOUNCE = "1HGCM82633A004352|0001|001122334455|665544332211|0f"
ACTIVATION = "0e00|00|0000|0000"
POLICY = {"allowed_types": ["8001", "8002"], "max_data": 32}


def _doc(**over):
    base = {
        "announce": ANNOUNCE,
        "activation": ACTIVATION,
        "message": assemble_message("0e00", "8001", "22f190"),
        "policy": dict(POLICY),
    }
    base.update(over)
    return base


def test_profile_vin_and_address_ranges():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["activation_types"] == list(ACTIVATION_TYPES)
    assert front["payload_types"] == list(PAYLOAD_TYPES)
    assert front["entity_range"] == list(ENTITY_RANGE)
    assert front["tester_range"] == list(TESTER_RANGE)
    assert front["vin_length"] == 17
    assert normalize_vin("1hgcm82633a004352") == VIN
    assert normalize_address("0e00", "tester") == 0x0E00
    assert normalize_address("0EFF", "tester") == 0x0EFF
    assert normalize_address("0x0001") == 0x0001
    with pytest.raises(ValueError):
        normalize_vin("1HGCM82633A00435I")
    with pytest.raises(ValueError):
        normalize_vin("1HGCM82633A00435O")
    with pytest.raises(ValueError):
        normalize_vin("1HGCM82633A0043520")
    with pytest.raises(ValueError):
        normalize_vin("1HGCM82633A00435")
    with pytest.raises(ValueError):
        normalize_address("0001", "tester")
    with pytest.raises(ValueError):
        normalize_address("0e00", "entity")
    with pytest.raises(ValueError):
        normalize_address("0E0", "tester")


def test_announcement_and_activation_parsing():
    announcement = parse_announcement(ANNOUNCE)
    assert announcement["vin"] == VIN
    assert announcement["address"] == 0x0001
    assert announcement["eid"] == "001122334455"
    assert announcement["action"] == "0f"
    upper = parse_announcement("1hgcm82633a004352|0001|001122334455|665544332211|0F")
    assert upper["action"] == "0f"
    with pytest.raises(ValueError):
        parse_announcement("1HGCM82633A004352|0001|001122334455|665544332211|11")
    with pytest.raises(ValueError):
        parse_announcement("1HGCM82633A004352|0001|0011223344|665544332211|0f")
    with pytest.raises(ValueError):
        parse_announcement("1HGCM82633A004352|0e00|001122334455|665544332211|0f")
    with pytest.raises(ValueError):
        parse_announcement("1HGCM82633A004352|0001|001122334455|665544332211")
    activation = parse_activation("0E00|E0|0000|0000")
    assert activation["tester"] == 0x0E00
    assert activation["type"] == "e0"
    with pytest.raises(ValueError):
        parse_activation("0e00|0f|0000|0000")
    with pytest.raises(ValueError):
        parse_activation("0001|00|0000|0000")
    with pytest.raises(ValueError):
        parse_activation("0e00|00|000|0000")
    with pytest.raises(ValueError):
        parse_activation("0e00|00|0000|0001")


def test_message_framing_and_declared_length():
    text = assemble_message("0e00", "8001", "22f190")
    assert text == "0e00|8001|0003|22f190"
    message = parse_message(text)
    assert message["ident"] == 0x0E00
    assert message["type"] == "8001"
    assert message["length"] == 3
    assert message["data"] == "22f190"
    with pytest.raises(ValueError):
        parse_message("0e00|8001|0002|22f190")
    with pytest.raises(ValueError):
        parse_message("0e00|8001|0003|22f19")
    with pytest.raises(ValueError):
        parse_message("0e00|8009|0003|22f190")
    with pytest.raises(ValueError):
        assemble_message("0e00", "8009", "22f190")
    with pytest.raises(ValueError):
        assemble_message("0e00", "8001", "22f19")
    with pytest.raises(ValueError):
        assemble_message("0e00", "8001", "ab" * (MAX_DATA + 1))
    with pytest.raises(ValueError):
        assemble_message("0001", "8001", "22f190")


def test_session_policy_binding():
    announcement = parse_announcement(ANNOUNCE)
    activation = parse_activation(ACTIVATION)
    message = parse_message(assemble_message("0e00", "8001", "22f190"))
    assert evaluate_session(announcement, activation, message, POLICY)["state"] == "ok"
    other = dict(message, ident=0x0E02)
    assert evaluate_session(announcement, activation, other, POLICY)["reason"] == (
        "tester_mismatch"
    )
    strange = dict(message, type="8009")
    assert evaluate_session(announcement, activation, strange, POLICY)["reason"] == (
        "payload_not_permitted"
    )
    assert evaluate_session(announcement, activation, message, {"allowed_types": ["8001"], "max_data": 2})[
        "reason"
    ] == "payload_too_long"
    oem = dict(activation, type="01")
    assert evaluate_session(announcement, oem, message, POLICY)["reason"] == (
        "activation_not_permitted"
    )
    with pytest.raises(ValueError):
        evaluate_session(announcement, activation, message, "policy")


def test_session_walk_and_rollback():
    accepted = run_doip_session(_doc())
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["vin"] == VIN
    assert accepted["payload"] == "22f190"
    assert accepted["tester"] == "0e00"
    weak = run_doip_session(_doc(message="0e00|8001|0002|22f190"))
    assert weak["state"] == "rejected"
    assert weak["stage"] == "message"
    assert weak["stages"] == ["announce", "activation", "message"]
    assert weak["vin"] == ""
    assert weak["payload"] == ""
    assert weak["tester"] == ""
    broken = run_doip_session(_doc(announce="1HGCM82633A004352|0001|001122334455|665544332211|11"))
    assert broken["stage"] == "announce"
    assert broken["stages"] == ["announce"]
    denied = run_doip_session(_doc(message=assemble_message("0e02", "8001", "22f190")))
    assert denied["stage"] == "policy"
    assert denied["stages"] == list(STAGES[:4])
    assert denied["tester"] == ""
    assert run_doip_session(_doc()) == accepted