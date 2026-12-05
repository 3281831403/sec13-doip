"""DoIP session gate for one external test equipment connection.

A vehicle announcement names the VIN, the entity address, the entity and group
identifiers and the further action byte.  A routing activation names the tester
address, the activation type, the OEM field and a reserved word that must be
zero.  A diagnostic message carries the tester address, the payload type, the
declared data length and the data itself.  The session walks announce,
activation, message, policy and emit; a refusal stops at its own stage, keeps
the stages already walked and clears the VIN and payload it would publish.
"""

from __future__ import annotations

import re

ERROR = "invalid diagnostic session"
STAGES = ("announce", "activation", "message", "policy", "emit")
ACTIVATION_TYPES = ("00", "01", "e0")
FURTHER_ACTIONS = ("00", "0f", "10")
PAYLOAD_TYPES = ("8001", "8002", "8003")
ENTITY_RANGE = (0x0001, 0x0DFF)
TESTER_RANGE = (0x0E00, 0x0EFF)
MAX_DATA = 64
VIN_LENGTH = 17
VIN_PATTERN = re.compile(r"[A-HJ-NPR-Z0-9]+")
HEX_PATTERN = re.compile(r"[0-9a-f]+")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit).lower()
    if not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def profile():
    """Report the DoIP vocabulary and the address ranges in force."""
    return {
        "stages": list(STAGES),
        "activation_types": list(ACTIVATION_TYPES),
        "further_actions": list(FURTHER_ACTIONS),
        "payload_types": list(PAYLOAD_TYPES),
        "entity_range": list(ENTITY_RANGE),
        "tester_range": list(TESTER_RANGE),
        "max_data": MAX_DATA,
        "vin_length": VIN_LENGTH,
    }


def normalize_vin(text):
    """Fold one vehicle identification number into its upper case form."""
    body = _text(text, 20).strip().upper()
    if not VIN_PATTERN.fullmatch(body) or len(body) != VIN_LENGTH:
        raise ValueError(ERROR)
    return body


def normalize_address(text, role="entity"):
    """Read a four digit logical address inside its role range."""
    body = _text(text, 6).lower()
    if body.startswith("0x"):
        body = body[2:]
    if len(body) != 4 or not HEX_PATTERN.fullmatch(body):
        raise ValueError(ERROR)
    number = int(body, 16)
    if role not in ("entity", "tester"):
        raise ValueError(ERROR)
    low, high = ENTITY_RANGE if role == "entity" else TESTER_RANGE
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def parse_announcement(text):
    """Decode one vehicle announcement."""
    parts = _text(text, 120).split("|")
    if len(parts) != 5:
        raise ValueError(ERROR)
    vin, address, eid, gid, action = parts
    vin = normalize_vin(vin)
    address = normalize_address(address, "entity")
    eid = _hex(eid, 12)
    gid = _hex(gid, 12)
    if len(eid) != 12 or len(gid) != 12:
        raise ValueError(ERROR)
    # the further action byte is case insensitive, reported lower case
    action = action.lower()
    if action not in FURTHER_ACTIONS:
        raise ValueError(ERROR)
    return {"vin": vin, "address": address, "eid": eid, "gid": gid, "action": action}


def parse_activation(text):
    """Decode one routing activation request."""
    parts = _text(text, 40).split("|")
    if len(parts) != 4:
        raise ValueError(ERROR)
    tester, kind, oem, reserved = parts
    tester = normalize_address(tester, "tester")
    kind = kind.lower()
    if len(kind) != 2 or not HEX_PATTERN.fullmatch(kind):
        raise ValueError(ERROR)
    if kind not in ACTIVATION_TYPES:
        raise ValueError(ERROR)
    oem = oem.lower()
    if len(oem) != 4 or not HEX_PATTERN.fullmatch(oem):
        raise ValueError(ERROR)
    if reserved.lower() != "0000":
        raise ValueError(ERROR)
    return {"tester": tester, "type": kind, "oem": oem}


def assemble_message(tester, payload_type, data):
    """Frame one diagnostic message with its declared byte length."""
    source = normalize_address(tester, "tester")
    kind = _text(payload_type, 6).lower()
    if kind.startswith("0x"):
        kind = kind[2:]
    if len(kind) != 4 or not HEX_PATTERN.fullmatch(kind):
        raise ValueError(ERROR)
    if kind not in PAYLOAD_TYPES:
        raise ValueError(ERROR)
    body = _text(data, MAX_DATA * 2).lower()
    if not body or len(body) % 2 or not HEX_PATTERN.fullmatch(body):
        raise ValueError(ERROR)
    if len(body) // 2 > MAX_DATA:
        raise ValueError(ERROR)
    length = "%04x" % (len(body) // 2)
    return "%04x|%s|%s|%s" % (source, kind, length, body)


def parse_message(text):
    """Decode one framed diagnostic message."""
    parts = _text(text, 400).split("|")
    if len(parts) != 4:
        raise ValueError(ERROR)
    ident, kind, length, data = parts
    ident = _hex(ident, 4)
    kind = _hex(kind, 4)
    length = _hex(length, 4)
    data = data.lower()
    if len(ident) != 4 or len(kind) != 4 or len(length) != 4:
        raise ValueError(ERROR)
    if not data or len(data) % 2 or not HEX_PATTERN.fullmatch(data):
        raise ValueError(ERROR)
    if len(data) // 2 > MAX_DATA:
        raise ValueError(ERROR)
    declared = int(length, 16)
    if declared != len(data) // 2:
        raise ValueError(ERROR)
    if kind not in PAYLOAD_TYPES:
        raise ValueError(ERROR)
    return {"ident": int(ident, 16), "type": kind, "length": declared, "data": data}


def evaluate_session(announcement, activation, message, policy):
    """Bind one message to the activated tester and the session policy."""
    result = {"state": "rejected", "reason": "", "payload": ""}
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    allowed = policy.get("allowed_types") or ()
    if message["type"] not in allowed:
        result["reason"] = "payload_not_permitted"
        return result
    if message["ident"] != activation["tester"]:
        result["reason"] = "tester_mismatch"
        return result
    limit = policy.get("max_data", MAX_DATA)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError(ERROR)
    if message["length"] > limit:
        result["reason"] = "payload_too_long"
        return result
    if activation["type"] not in ("00", "e0"):
        result["reason"] = "activation_not_permitted"
        return result
    result.update(state="ok", payload=message["data"])
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["vin"] = ""
    result["payload"] = ""
    result["tester"] = ""
    return result


def run_doip_session(document):
    """Walk announce, activation, message, policy and emit for one session."""
    result = {
        "state": "rejected",
        "stage": "announce",
        "reason": "",
        "stages": [],
        "vin": "",
        "payload": "",
        "tester": "",
    }
    if not isinstance(document, dict) or set(document) != {
        "announce",
        "activation",
        "message",
        "policy",
    }:
        return _reject(result, "announce", "malformed_document")
    try:
        announcement = parse_announcement(document["announce"])
    except (TypeError, ValueError):
        return _reject(result, "announce", "malformed_announcement")
    try:
        activation = parse_activation(document["activation"])
    except (TypeError, ValueError):
        return _reject(result, "activation", "malformed_activation")
    try:
        message = parse_message(document["message"])
    except (TypeError, ValueError):
        return _reject(result, "message", "malformed_message")
    try:
        verdict = evaluate_session(announcement, activation, message, document["policy"])
    except (TypeError, ValueError):
        return _reject(result, "policy", "malformed_policy")
    if verdict["state"] != "ok":
        return _reject(result, "policy", verdict["reason"])
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        vin=announcement["vin"],
        payload=message["data"],
        tester="%04x" % activation["tester"],
    )
    return result
