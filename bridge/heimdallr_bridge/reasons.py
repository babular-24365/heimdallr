"""Plain-English meanings of 802.11 deauth/disassoc reason codes (IEEE 802.11-2020, table 9-49)."""

from typing import Optional

REASONS = {
    1: "unspecified",
    2: "previous authentication no longer valid",
    3: "station is leaving",
    4: "inactive too long",
    5: "AP is too busy",
    6: "frame from a station that isn't authenticated",
    7: "frame from a station that isn't associated",
    8: "station left the network",
    9: "station isn't authenticated yet",
    10: "power capability not acceptable",
    11: "supported channels not acceptable",
    12: "BSS transition (steered to another AP)",
    13: "invalid element",
    14: "message integrity check failure",
    15: "4-way handshake timeout",
    16: "group key handshake timeout",
    17: "handshake element mismatch",
    18: "invalid group cipher",
    19: "invalid pairwise cipher",
    20: "invalid AKMP",
    21: "unsupported RSNE version",
    22: "invalid RSNE capabilities",
    23: "802.1X authentication failed",
    24: "cipher suite rejected",
    25: "TDLS teardown: peer unreachable",
    26: "TDLS teardown: unspecified",
    32: "unspecified QoS reason",
    33: "not enough bandwidth",
    34: "too many lost frames (poor signal)",
    35: "transmitting outside TXOP limits",
    36: "peer is leaving",
    37: "peer refused the mechanism",
    38: "peer needs setup first",
    39: "timeout",
    45: "peer key mismatch",
    46: "authorized access limit reached",
    47: "external service requirements",
    48: "invalid FT action frame count",
    49: "invalid PMKID",
    50: "invalid MDE",
    51: "invalid FTE",
    66: "AP is switching channels",
}


def describe(reason: Optional[int], protected: bool = False) -> str:
    """'reason 8: station left the network', or why the reason isn't known."""
    if reason is None:
        return "reason hidden (protected frame)" if protected else "no reason code"
    text = REASONS.get(reason)
    return "reason %d: %s" % (reason, text) if text else "reason %d" % reason
