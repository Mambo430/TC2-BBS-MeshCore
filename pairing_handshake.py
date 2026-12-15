import base64
import binascii
import os
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from noise.connection import Keypair, NoiseConnection
from noise.exceptions import NoiseHandshakeError, NoiseInvalidMessage, NoiseValueError

from sync_protocol import MAX_FRAME_BYTES


PREFIX = "~BP1|"
NOISE_PROTOCOL = b"Noise_XX_25519_ChaChaPoly_BLAKE2s"
PROLOGUE_LABEL = b"TC2-BBS pairing v1|"
CONFIRM_LABEL = b"TC2-BBS pairing confirm v1|"
SYNC_SECRET_INFO = b"TC2-BBS sync secret v1"
CHUNK_BYTES = 54
MAX_PARTS = 99
KIND_MSG1 = "1"
KIND_MSG2 = "2"
KIND_MSG3 = "3"
KIND_INITIATOR_CONFIRM = "I"
KIND_RESPONDER_CONFIRM = "R"
KINDS = (KIND_MSG1, KIND_MSG2, KIND_MSG3, KIND_INITIATOR_CONFIRM, KIND_RESPONDER_CONFIRM)
_REQUEST_ID = re.compile(r"[0-9a-f]{32}\Z")
_PART = re.compile(r"[0-9]{2}\Z")


class HandshakeError(ValueError):
    pass


@dataclass(frozen=True)
class DataFrame:
    request_id: str
    kind: str
    index: int
    count: int
    data: bytes


@dataclass(frozen=True)
class AckFrame:
    request_id: str
    kind: str
    index: int


def _validate_request_id(request_id):
    if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
        raise HandshakeError("Invalid pairing request ID")
    return request_id


def _validate_kind(kind):
    if kind not in KINDS:
        raise HandshakeError("Invalid handshake message kind")
    return kind


def data_frame(request_id, kind, index, count, data):
    _validate_request_id(request_id)
    _validate_kind(kind)
    if not 0 <= index < count <= MAX_PARTS or not isinstance(data, bytes) or not data:
        raise HandshakeError("Invalid handshake part")
    if len(data) > CHUNK_BYTES or (index < count - 1 and len(data) != CHUNK_BYTES):
        raise HandshakeError("Invalid handshake part size")
    encoded = base64.urlsafe_b64encode(data).decode("ascii")
    text = f"{PREFIX}{request_id}|{kind}|{index:02d}|{count:02d}|{encoded}"
    if len(text) > MAX_FRAME_BYTES:
        raise HandshakeError("Handshake frame exceeds the size limit")
    return text


def ack_frame(request_id, kind, index):
    _validate_request_id(request_id)
    _validate_kind(kind)
    if not 0 <= index <= MAX_PARTS:
        raise HandshakeError("Invalid handshake part")
    return f"{PREFIX}{request_id}|K|{kind}|{index:02d}"


def split_message(request_id, kind, payload):
    if not isinstance(payload, bytes) or not payload:
        raise HandshakeError("Invalid handshake message")
    count = (len(payload) + CHUNK_BYTES - 1) // CHUNK_BYTES
    if count > MAX_PARTS:
        raise HandshakeError("Handshake message has too many parts")
    return [
        data_frame(request_id, kind, index, count, payload[index * CHUNK_BYTES:(index + 1) * CHUNK_BYTES])
        for index in range(count)
    ]


def parse_frame(text):
    if not isinstance(text, str) or not text.isascii() or len(text) > MAX_FRAME_BYTES:
        raise HandshakeError("Invalid handshake frame")
    parts = text.split("|")
    if parts[0] != "~BP1":
        raise HandshakeError("Invalid handshake frame prefix")
    if len(parts) == 5 and parts[2] == "K":
        request_id, kind, index = parts[1], parts[3], parts[4]
        _validate_request_id(request_id)
        _validate_kind(kind)
        if not _PART.fullmatch(index):
            raise HandshakeError("Invalid handshake part number")
        return AckFrame(request_id, kind, int(index))
    if len(parts) != 6:
        raise HandshakeError("Invalid handshake frame format")
    request_id, kind, index, count, encoded = parts[1:]
    _validate_request_id(request_id)
    _validate_kind(kind)
    if not _PART.fullmatch(index) or not _PART.fullmatch(count):
        raise HandshakeError("Invalid handshake part number")
    index, count = int(index), int(count)
    if not 1 <= count <= MAX_PARTS or index >= count:
        raise HandshakeError("Invalid handshake part count")
    try:
        data = base64.b64decode(encoded, altchars=b"-_", validate=True)
    except (ValueError, binascii.Error) as error:
        raise HandshakeError("Invalid handshake part data") from error
    # Reject non-canonical encodings so that each frame has exactly one representation.
    if not data or base64.urlsafe_b64encode(data).decode("ascii") != encoded:
        raise HandshakeError("Invalid handshake part data")
    if index < count - 1 and len(data) != CHUNK_BYTES:
        raise HandshakeError("Invalid handshake part size")
    if len(data) > CHUNK_BYTES:
        raise HandshakeError("Invalid handshake part size")
    return DataFrame(request_id, kind, index, count, data)


class OutgoingMessage:
    """Sends one handshake message one frame at a time; each frame must be acknowledged."""

    def __init__(self, request_id, kind, payload):
        self._frames = split_message(request_id, kind, payload)
        self._request_id = request_id
        self._kind = kind
        self._next = 0

    @property
    def done(self):
        return self._next >= len(self._frames)

    def current(self):
        return None if self.done else self._frames[self._next]

    def acknowledge(self, ack):
        """Advance only when the acknowledgement matches the frame currently awaiting it."""
        if self.done or not isinstance(ack, AckFrame):
            return False
        if (ack.request_id, ack.kind, ack.index) != (self._request_id, self._kind, self._next):
            return False
        self._next += 1
        return True


class IncomingMessage:
    """Reassembles one handshake message and acknowledges every valid frame, including duplicates."""

    def __init__(self, request_id, kind):
        self._request_id = request_id
        self._kind = kind
        self._count = None
        self._parts = []

    @property
    def complete(self):
        return self._count is not None and len(self._parts) == self._count

    def accept(self, frame):
        """Return (ack_text, payload) where payload is set once the final part arrives."""
        if not isinstance(frame, DataFrame) or (frame.request_id, frame.kind) != (self._request_id, self._kind):
            raise HandshakeError("Handshake frame does not match the expected message")
        if self._count is not None and frame.count != self._count:
            raise HandshakeError("Handshake part count changed")
        if frame.index < len(self._parts):
            if self._parts[frame.index] != frame.data:
                raise HandshakeError("Conflicting duplicate handshake part")
            return ack_frame(self._request_id, self._kind, frame.index), None
        if frame.index != len(self._parts):
            # Stop-and-wait senders never skip parts, so a gap is a protocol error.
            raise HandshakeError("Out-of-order handshake part")
        self._count = frame.count
        self._parts.append(frame.data)
        ack = ack_frame(self._request_id, self._kind, frame.index)
        return ack, (b"".join(self._parts) if self.complete else None)


def _validate_public_key(key):
    if not isinstance(key, bytes) or len(key) != 32:
        raise HandshakeError("Pinned identity must be a 32-byte Ed25519 public key")
    return key


def confirmation_input(role_kind, handshake_hash):
    return CONFIRM_LABEL + role_kind.encode("ascii") + b"|" + handshake_hash


class PairingSession:
    """One side of a Noise XX handshake followed by signed key confirmation.

    The Noise static keys are fresh per session. Identity comes from each side's
    Ed25519 companion key, which signs the handshake hash. Each side verifies the
    other's signature against the pinned public key. The sync secret is released
    only after both confirmations verify.
    """

    def __init__(self, initiator, request_id, local_identity, peer_identity):
        self.initiator = bool(initiator)
        self._request_id = _validate_request_id(request_id)
        self._local = _validate_public_key(local_identity)
        self._peer = _validate_public_key(peer_identity)
        initiator_key, responder_key = (self._local, self._peer) if self.initiator else (self._peer, self._local)
        self._noise = NoiseConnection.from_name(NOISE_PROTOCOL)
        if self.initiator:
            self._noise.set_as_initiator()
        else:
            self._noise.set_as_responder()
        self._noise.set_keypair_from_private_bytes(Keypair.STATIC, os.urandom(32))
        self._noise.set_prologue(
            PROLOGUE_LABEL + initiator_key.hex().encode("ascii") + b"|"
            + responder_key.hex().encode("ascii") + b"|" + request_id.encode("ascii")
        )
        self._noise.start_handshake()
        self._stage = "start"
        self._peer_confirmed = False
        self._local_confirmed = False

    @property
    def _role_kind(self):
        return "I" if self.initiator else "R"

    @property
    def _peer_role_kind(self):
        return "R" if self.initiator else "I"

    def _noise_step(self, operation, data=b""):
        try:
            return bytes(operation(data))
        except (NoiseHandshakeError, NoiseInvalidMessage, NoiseValueError, InvalidTag) as error:
            raise HandshakeError("Handshake message rejected") from error

    def initiator_first_message(self):
        if not self.initiator or self._stage != "start":
            raise HandshakeError("Handshake step is out of order")
        self._stage = "sent-1"
        return self._noise_step(self._noise.write_message)

    def responder_handle_first(self, payload):
        if self.initiator or self._stage != "start":
            raise HandshakeError("Handshake step is out of order")
        self._noise_step(self._noise.read_message, payload)
        self._stage = "sent-2"
        return self._noise_step(self._noise.write_message)

    def initiator_handle_second(self, payload):
        if not self.initiator or self._stage != "sent-1":
            raise HandshakeError("Handshake step is out of order")
        self._noise_step(self._noise.read_message, payload)
        self._stage = "sent-3"
        return self._noise_step(self._noise.write_message)

    def responder_handle_third(self, payload):
        if self.initiator or self._stage != "sent-2":
            raise HandshakeError("Handshake step is out of order")
        self._noise_step(self._noise.read_message, payload)
        self._stage = "established"

    def _require_established(self):
        if not self._noise.handshake_finished or self._stage not in ("sent-3", "established"):
            raise HandshakeError("Handshake is not finished")

    def confirmation_input(self):
        """Bytes this side must sign with its companion Ed25519 key."""
        self._require_established()
        return confirmation_input(self._role_kind, self._noise.get_handshake_hash())

    def seal_confirmation(self, signature):
        """Encrypt this side's signature with the transport key for its direction."""
        self._require_established()
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise HandshakeError("Confirmation signature must be 64 bytes")
        if self._local_confirmed:
            raise HandshakeError("Confirmation already sent")
        self._local_confirmed = True
        return self._noise.encrypt(signature)

    def open_confirmation(self, ciphertext):
        """Decrypt and verify the peer's signature against its pinned Ed25519 key."""
        self._require_established()
        if self._peer_confirmed:
            raise HandshakeError("Peer confirmation already verified")
        try:
            signature = self._noise.decrypt(ciphertext)
        except NoiseInvalidMessage as error:
            raise HandshakeError("Peer confirmation failed authentication") from error
        message = confirmation_input(self._peer_role_kind, self._noise.get_handshake_hash())
        try:
            Ed25519PublicKey.from_public_bytes(self._peer).verify(signature, message)
        except InvalidSignature as error:
            raise HandshakeError("Peer identity signature is invalid") from error
        self._peer_confirmed = True

    def sync_secret(self):
        """Derive the 32-byte sync secret once both confirmations have verified."""
        if not (self._peer_confirmed and self._local_confirmed):
            raise HandshakeError("Sync secret is released only after mutual confirmation")
        # Both directions of the transport share one key: the initiator's send key is the responder's receive key.
        transport = self._noise.noise_protocol
        key = (transport.cipher_state_encrypt if self.initiator else transport.cipher_state_decrypt).k
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=self._noise.get_handshake_hash(), info=SYNC_SECRET_INFO
        ).derive(key)
