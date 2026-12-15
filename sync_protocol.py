import base64
import binascii
import hashlib
import hmac
import re
from dataclasses import dataclass

from identities import normalize_public_key


PREFIX = "~B1|"
CHUNK_BYTES = 24
MAX_MESSAGE_BYTES = 4096
MAX_PARTS = (MAX_MESSAGE_BYTES + CHUNK_BYTES - 1) // CHUNK_BYTES
MAX_FRAME_BYTES = 120
_ID = re.compile(r"[0-9a-f]{32}\Z")
_MAC = re.compile(r"[0-9a-f]{32}\Z")


class ProtocolError(ValueError):
    pass


@dataclass(frozen=True)
class DataFrame:
    event_id: str
    index: int
    total: int
    data: bytes


@dataclass(frozen=True)
class AckFrame:
    event_id: str


def _validate_id(event_id):
    if not isinstance(event_id, str) or not _ID.fullmatch(event_id):
        raise ProtocolError("Invalid event ID")


def _tag(secret, sender, recipient, header):
    if not isinstance(secret, bytes) or len(secret) != 32:
        raise ProtocolError("Peer secret must be 32 bytes")
    try:
        identities = bytes.fromhex(normalize_public_key(sender)) + bytes.fromhex(normalize_public_key(recipient))
    except ValueError as error:
        raise ProtocolError("Invalid peer identity") from error
    return hmac.new(secret, b"TC2-BBS-sync-v1\0" + identities + header.encode("ascii"), hashlib.sha256).hexdigest()[:32]


def _frame(header, secret, sender, recipient):
    result = f"{header}|{_tag(secret, sender, recipient, header)}"
    if len(result.encode("ascii")) > MAX_FRAME_BYTES:
        raise ProtocolError("Frame exceeds the size limit")
    return result


def data_frames(event_id, payload, secret, sender, recipient):
    _validate_id(event_id)
    if not isinstance(payload, bytes) or not 1 <= len(payload) <= MAX_MESSAGE_BYTES:
        raise ProtocolError("Invalid event payload size")
    total = (len(payload) + CHUNK_BYTES - 1) // CHUNK_BYTES
    frames = []
    for index in range(total):
        data = base64.urlsafe_b64encode(payload[index * CHUNK_BYTES:(index + 1) * CHUNK_BYTES]).decode("ascii")
        header = f"{PREFIX}D|{event_id}|{index:03d}|{total:03d}|{data}"
        frames.append(_frame(header, secret, sender, recipient))
    return frames


def ack_frame(event_id, secret, sender, recipient):
    _validate_id(event_id)
    return _frame(f"{PREFIX}A|{event_id}", secret, sender, recipient)


def parse_frame(text, secret, sender, recipient):
    if not isinstance(text, str) or not text.isascii() or len(text) > MAX_FRAME_BYTES:
        raise ProtocolError("Invalid frame")
    parts = text.split("|")
    if len(parts) not in (4, 7) or parts[0] != "~B1":
        raise ProtocolError("Invalid frame format")
    header, supplied = text.rsplit("|", 1)
    if not _MAC.fullmatch(supplied) or not hmac.compare_digest(supplied, _tag(secret, sender, recipient, header)):
        raise ProtocolError("Frame authentication failed")
    _validate_id(parts[2])
    if parts[1] == "A" and len(parts) == 4:
        return AckFrame(parts[2])
    if parts[1] != "D" or len(parts) != 7:
        raise ProtocolError("Unknown frame type")
    if not re.fullmatch(r"[0-9]{3}", parts[3]) or not re.fullmatch(r"[0-9]{3}", parts[4]):
        raise ProtocolError("Invalid part number")
    index, total = int(parts[3]), int(parts[4])
    if not 1 <= total <= MAX_PARTS or index >= total:
        raise ProtocolError("Invalid part count")
    try:
        data = base64.b64decode(parts[5], altchars=b"-_", validate=True)
    except (ValueError, binascii.Error) as error:
        raise ProtocolError("Invalid part data") from error
    if not data or len(data) > CHUNK_BYTES or (index < total - 1 and len(data) != CHUNK_BYTES):
        raise ProtocolError("Invalid part size")
    return DataFrame(parts[2], index, total, data)
