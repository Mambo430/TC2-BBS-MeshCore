import hashlib
import logging
import time
from collections import deque
from dataclasses import dataclass, field

from pairing_handshake import (
    KIND_INITIATOR_CONFIRM, KIND_MSG1, KIND_MSG2, KIND_MSG3, KIND_RESPONDER_CONFIRM,
    AckFrame, HandshakeError, IncomingMessage, OutgoingMessage, PairingSession, parse_frame,
)
from pairing_store import (
    close_competing_requests, handshake_candidates, record_handshake_outcome, responder_handshake_open,
)
from sync_store import activate_handshake_peer


HANDSHAKE_RETRY_SECONDS = 30
HANDSHAKE_MAX_ATTEMPTS = 8
HANDSHAKE_LINGER_SECONDS = 600
HANDSHAKE_MAX_RESTARTS = 2
HANDSHAKE_RESTART_SECONDS = 300
logger = logging.getLogger(__name__)


@dataclass
class _Handshake:
    request_id: str
    peer: str
    session: PairingSession
    initiator: bool
    queue: deque = field(default_factory=deque)
    incoming: dict = field(default_factory=dict)
    secret: bytes = None
    sent_confirmation: bool = False
    attempts: int = 0
    restarts: int = 0
    next_send_at: float = 0
    finished_at: float = None


class HandshakeDriver:
    """Runs chunked Noise XX pairing handshakes over direct messages.

    Messages are sent one frame at a time. Each frame must be acknowledged before
    the next one is sent, and every valid incoming frame is acknowledged, including
    duplicates. When both nodes have an open request to each other, only the node with
    the lower public key starts a handshake; the other node answers. A handshake that receives no acknowledgement after
    HANDSHAKE_MAX_ATTEMPTS sends fails. An initiator then retries the same request
    up to HANDSHAKE_MAX_RESTARTS times, waiting HANDSHAKE_RESTART_SECONDS before each
    retry. Only after the last retry does it record a terminal failure. A completed
    handshake stores its sync secret in the database.
    """

    def __init__(self, conn, local_key, pinned_peers, send, sign, clock=time.monotonic):
        self._conn = conn
        self._local = bytes.fromhex(local_key)
        self._pinned = frozenset(pinned_peers)
        self._send = send
        self._sign = sign
        self._clock = clock
        self._handshakes = {}
        self._retries = {}

    async def tick(self):
        now = self._clock()
        self._prune(now)
        busy = {handshake.peer for handshake in self._handshakes.values() if handshake.finished_at is None}
        seen = set()
        for request_id, peer in handshake_candidates(self._conn):
            # Only the first candidate per peer is considered. If it is waiting to retry,
            # the peer's other requests wait too, so one handshake runs per peer at a time.
            if peer in seen:
                continue
            seen.add(peer)
            if peer in busy or request_id in self._handshakes or not self._starts_handshake_to(peer):
                continue
            retry_at, restarts = self._retries.get(request_id, (0, 0))
            if now < retry_at:
                continue
            session = PairingSession(True, request_id, self._local, bytes.fromhex(peer))
            handshake = _Handshake(request_id, peer, session, initiator=True, restarts=restarts)
            handshake.queue.append(OutgoingMessage(request_id, KIND_MSG1, session.initiator_first_message()))
            self._handshakes[request_id] = handshake
            logger.info("Starting pairing handshake %s (attempt %s)", request_id[:8], restarts + 1)
        for handshake in list(self._handshakes.values()):
            if handshake.finished_at is not None or not handshake.queue or now < handshake.next_send_at:
                continue
            if handshake.attempts >= HANDSHAKE_MAX_ATTEMPTS:
                self._fail(handshake, "no acknowledgement from the peer")
                continue
            handshake.attempts += 1
            handshake.next_send_at = now + HANDSHAKE_RETRY_SECONDS
            await self._send(handshake.peer, handshake.queue[0].current())


    async def receive(self, peer, text):
        try:
            frame = parse_frame(text)
        except HandshakeError as error:
            logger.warning("Rejected handshake frame: %s", error)
            return
        if isinstance(frame, AckFrame):
            self._receive_ack(peer, frame)
        else:
            await self._receive_data(peer, frame)

    def _receive_ack(self, peer, frame):
        handshake = self._handshakes.get(frame.request_id)
        if handshake is None or handshake.peer != peer or handshake.finished_at is not None:
            return
        if not handshake.queue or not handshake.queue[0].acknowledge(frame):
            return
        handshake.attempts = 0
        handshake.next_send_at = 0
        while handshake.queue and handshake.queue[0].done:
            handshake.queue.popleft()
        if handshake.secret is not None and not handshake.queue:
            self._complete(handshake)

    async def _receive_data(self, peer, frame):
        handshake = self._handshakes.get(frame.request_id)
        if handshake is not None and handshake.peer != peer:
            return
        if handshake is not None and self._restarts(handshake, frame):
            logger.info("Peer restarted pairing handshake %s", frame.request_id[:8])
            del self._handshakes[frame.request_id]
            handshake = None
        if handshake is None:
            if frame.kind != KIND_MSG1 or not self._accepts_handshake_from(peer):
                return
            if not responder_handshake_open(self._conn, peer, frame.request_id):
                return
            session = PairingSession(False, frame.request_id, self._local, bytes.fromhex(peer))
            handshake = _Handshake(frame.request_id, peer, session, initiator=False)
            self._handshakes[frame.request_id] = handshake
        # Finished handshakes still acknowledge retransmissions, so the peer can finish too.
        # IncomingMessage returns a payload only once, so no step runs twice.
        if not self._expected(handshake, frame.kind):
            return
        message = handshake.incoming.get(frame.kind)
        if message is None:
            if not self._gate_open(handshake, frame.kind):
                return
            message = handshake.incoming[frame.kind] = IncomingMessage(frame.request_id, frame.kind)
        try:
            ack, payload = message.accept(frame)
        except HandshakeError as error:
            logger.warning("Rejected handshake part: %s", error)
            return
        if payload is not None:
            try:
                await self._handle(handshake, frame.kind, payload)
            except HandshakeError as error:
                self._fail(handshake, str(error))
                return
        await self._send(peer, ack)

    def _restarts(self, handshake, frame):
        # A restarted initiator begins again at msg1 part 0 with a new ephemeral key.
        if handshake.initiator or frame.kind != KIND_MSG1 or frame.index != 0:
            return False
        if handshake.secret is not None or KIND_MSG1 not in handshake.incoming:
            return False
        try:
            handshake.incoming[KIND_MSG1].accept(frame)
        except HandshakeError:
            return True
        return False

    def _starts_handshake_to(self, peer):
        # Simultaneous requests: the node with the lower public key starts, the other answers.
        return peer in self._pinned and self._local < bytes.fromhex(peer)

    def _accepts_handshake_from(self, peer):
        return peer in self._pinned and bytes.fromhex(peer) < self._local

    @staticmethod
    def _expected(handshake, kind):
        if handshake.initiator:
            return kind in (KIND_MSG2, KIND_RESPONDER_CONFIRM)
        return kind in (KIND_MSG1, KIND_MSG3, KIND_INITIATOR_CONFIRM)

    @staticmethod
    def _gate_open(handshake, kind):
        if handshake.initiator:
            return kind == KIND_MSG2 or (kind == KIND_RESPONDER_CONFIRM and handshake.sent_confirmation)
        if kind == KIND_MSG3:
            return _complete_message(handshake, KIND_MSG1)
        if kind == KIND_INITIATOR_CONFIRM:
            return _complete_message(handshake, KIND_MSG3)
        return kind == KIND_MSG1

    async def _handle(self, handshake, kind, payload):
        session = handshake.session
        rid = handshake.request_id
        if kind == KIND_MSG1:
            handshake.queue.append(OutgoingMessage(rid, KIND_MSG2, session.responder_handle_first(payload)))
        elif kind == KIND_MSG2:
            handshake.queue.append(OutgoingMessage(rid, KIND_MSG3, session.initiator_handle_second(payload)))
            signature = await self._sign_confirmation(session)
            handshake.queue.append(OutgoingMessage(rid, KIND_INITIATOR_CONFIRM, session.seal_confirmation(signature)))
            handshake.sent_confirmation = True
        elif kind == KIND_MSG3:
            session.responder_handle_third(payload)
        elif kind == KIND_INITIATOR_CONFIRM:
            session.open_confirmation(payload)
            signature = await self._sign_confirmation(session)
            handshake.queue.append(OutgoingMessage(rid, KIND_RESPONDER_CONFIRM, session.seal_confirmation(signature)))
            handshake.secret = session.sync_secret()
        elif kind == KIND_RESPONDER_CONFIRM:
            session.open_confirmation(payload)
            handshake.secret = session.sync_secret()
            # The responder sends its confirmation only after receiving ours, so this
            # confirmation proves that our final message arrived. Nothing else is pending.
            handshake.queue.clear()
            self._complete(handshake)

    async def _sign_confirmation(self, session):
        signature = await self._sign(session.confirmation_input())
        if not isinstance(signature, bytes):
            raise HandshakeError("Unable to sign the pairing confirmation")
        return signature

    def _complete(self, handshake):
        handshake.finished_at = self._clock()
        self._retries.pop(handshake.request_id, None)
        fingerprint = hashlib.sha256(handshake.secret).hexdigest()[:16]
        if activate_handshake_peer(self._conn, handshake.peer, handshake.secret):
            record_handshake_outcome(self._conn, handshake.peer, handshake.request_id, "complete")
            # The other open requests for this peer would start a second handshake and
            # overwrite this secret, so they are closed.
            close_competing_requests(self._conn, handshake.peer, handshake.request_id)
            logger.info("Pairing handshake %s complete; sync secret fingerprint %s", handshake.request_id[:8], fingerprint)
        else:
            # The peer is configured by hand, so its static secret must not be replaced.
            record_handshake_outcome(self._conn, handshake.peer, handshake.request_id, "failed")
            logger.error("Pairing handshake %s not stored: peer %s is configured by hand", handshake.request_id[:8], handshake.peer[:12])

    def _fail(self, handshake, reason):
        self._handshakes.pop(handshake.request_id, None)
        if not handshake.initiator:
            logger.warning("Pairing handshake %s failed: %s", handshake.request_id[:8], reason)
            return
        if handshake.restarts < HANDSHAKE_MAX_RESTARTS:
            retry_at = self._clock() + HANDSHAKE_RESTART_SECONDS
            self._retries[handshake.request_id] = (retry_at, handshake.restarts + 1)
            logger.warning(
                "Pairing handshake %s failed: %s; retrying in %s seconds",
                handshake.request_id[:8], reason, HANDSHAKE_RESTART_SECONDS,
            )
            return
        self._retries.pop(handshake.request_id, None)
        logger.warning("Pairing handshake %s failed: %s; retries exhausted", handshake.request_id[:8], reason)
        record_handshake_outcome(self._conn, handshake.peer, handshake.request_id, "failed")

    def _prune(self, now):
        for request_id, handshake in list(self._handshakes.items()):
            if handshake.finished_at is not None and now - handshake.finished_at >= HANDSHAKE_LINGER_SECONDS:
                del self._handshakes[request_id]


def _complete_message(handshake, kind):
    message = handshake.incoming.get(kind)
    return message is not None and message.complete
