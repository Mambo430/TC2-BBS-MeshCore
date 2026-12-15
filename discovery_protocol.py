import re
from dataclasses import dataclass
from enum import Enum

from identities import normalize_public_key
from sync_protocol import MAX_FRAME_BYTES


DISCOVERY_PREFIX = "~BD1|"
PAIRING_PREFIX = "~BH1|"
DISCOVERY_CHANNEL = "#bbs-sync"
_REQUEST_ID = re.compile(r"[0-9a-f]{32}\Z")


class DiscoveryProtocolError(ValueError):
    pass


class PairingStatus(Enum):
    PENDING = "P"
    ACCEPTED = "A"
    DENIED = "D"


@dataclass(frozen=True)
class Announcement:
    public_key: str


@dataclass(frozen=True)
class PairingRequest:
    request_id: str


@dataclass(frozen=True)
class PairingResponse:
    request_id: str
    status: PairingStatus


def _validate_request_id(request_id):
    if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
        raise DiscoveryProtocolError("Invalid pairing request ID")
    return request_id


def _parts(text):
    if not isinstance(text, str) or not text.isascii() or len(text) > MAX_FRAME_BYTES:
        raise DiscoveryProtocolError("Invalid discovery frame")
    return text.split("|")


def announcement_frame(public_key):
    try:
        key = normalize_public_key(public_key)
    except ValueError as error:
        raise DiscoveryProtocolError("Invalid announced public key") from error
    return f"{DISCOVERY_PREFIX}A|{key}"


def parse_announcement(text):
    parts = _parts(text)
    if len(parts) != 3 or parts[:2] != ["~BD1", "A"]:
        raise DiscoveryProtocolError("Invalid announcement")
    try:
        key = normalize_public_key(parts[2])
    except ValueError as error:
        raise DiscoveryProtocolError("Invalid announced public key") from error
    if key != parts[2]:
        raise DiscoveryProtocolError("Announcement key must be lowercase")
    return Announcement(key)


def pairing_request_frame(request_id):
    return f"{PAIRING_PREFIX}Q|{_validate_request_id(request_id)}"


def pairing_response_frame(request_id, status):
    if not isinstance(status, PairingStatus):
        raise DiscoveryProtocolError("Invalid pairing status")
    return f"{PAIRING_PREFIX}S|{_validate_request_id(request_id)}|{status.value}"


def parse_pairing_frame(text):
    parts = _parts(text)
    if len(parts) == 3 and parts[:2] == ["~BH1", "Q"]:
        return PairingRequest(_validate_request_id(parts[2]))
    if len(parts) == 4 and parts[:2] == ["~BH1", "S"]:
        request_id = _validate_request_id(parts[2])
        try:
            status = PairingStatus(parts[3])
        except ValueError as error:
            raise DiscoveryProtocolError("Invalid pairing status") from error
        return PairingResponse(request_id, status)
    raise DiscoveryProtocolError("Invalid pairing frame")
