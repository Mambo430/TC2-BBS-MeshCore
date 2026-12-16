import re
import secrets
import time

from discovery_protocol import PairingStatus
from identities import normalize_public_key


REQUEST_EXPIRY_SECONDS = 7 * 24 * 60 * 60
HISTORY_SECONDS = 30 * 24 * 60 * 60
RETRY_SECONDS = 60 * 60
POLL_SECONDS = 6 * 60 * 60
MAX_UNANSWERED_SENDS = 12
MAX_PENDING_INCOMING = 100
MAX_PENDING_INCOMING_PER_PEER = 3
_REQUEST_ID = re.compile(r"[0-9a-f]{32}\Z")

_STATUS_BY_STATE = {
    "pending": PairingStatus.PENDING,
    "accepted": PairingStatus.ACCEPTED,
    "denied": PairingStatus.DENIED,
}


class PairingError(ValueError):
    pass


def initialize_pairing(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS pairing_requests (
            request_id TEXT PRIMARY KEY,
            peer TEXT NOT NULL,
            direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
            state TEXT NOT NULL CHECK (state IN ('pending', 'accepted', 'denied', 'expired')),
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            next_action_at REAL NOT NULL DEFAULT 0,
            sends INTEGER NOT NULL DEFAULT 0,
            responded_at REAL,
            closed_at REAL
        );
        CREATE INDEX IF NOT EXISTS pairing_requests_due
            ON pairing_requests (direction, state, next_action_at);
        CREATE TABLE IF NOT EXISTS pairing_handshake_outcomes (
            request_id TEXT PRIMARY KEY,
            peer TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('complete', 'failed')),
            updated_at REAL NOT NULL
        );
    """)


def new_request_id():
    return secrets.token_hex(16)


def _validate_request_id(request_id):
    if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
        raise PairingError("Invalid pairing request ID")
    return request_id


def _expire(conn, now):
    conn.execute(
        "UPDATE pairing_requests SET state='expired', closed_at=?, next_action_at=0 "
        "WHERE state='pending' AND expires_at <= ?",
        (now, now),
    )


def _expire_committed(conn, now):
    # Commit expiry separately: a rejected message raises inside its own
    # transaction, which would otherwise roll the expiry back.
    with conn:
        _expire(conn, now)


def _prune(conn, now):
    conn.execute(
        "DELETE FROM pairing_requests WHERE closed_at IS NOT NULL AND closed_at <= ?",
        (now - HISTORY_SECONDS,),
    )


def create_outgoing_request(conn, peer, request_id, now=None):
    """Record an outgoing request, or return the active one for the peer.

    A pending or accepted outgoing request without a handshake outcome suppresses
    new requests. A denied request, or one whose handshake finished or failed, may
    be replaced by a new explicit request.
    """
    peer = normalize_public_key(peer)
    _validate_request_id(request_id)
    now = time.time() if now is None else now
    with conn:
        existing = conn.execute(
            "SELECT r.request_id FROM pairing_requests r WHERE r.peer=? AND r.direction='outgoing' "
            "AND r.state IN ('pending', 'accepted') "
            "AND NOT EXISTS (SELECT 1 FROM pairing_handshake_outcomes o WHERE o.request_id=r.request_id) "
            "ORDER BY r.created_at LIMIT 1",
            (peer,),
        ).fetchone()
        if existing:
            return existing[0]
        conn.execute(
            "INSERT INTO pairing_requests (request_id, peer, direction, state, created_at, expires_at) "
            "VALUES (?, ?, 'outgoing', 'pending', ?, ?)",
            (request_id, peer, now, now + REQUEST_EXPIRY_SECONDS),
        )
    return request_id


def next_outgoing_request(conn, now=None):
    """Expire and prune stale rows, then return (peer, request_id, responded) if one is due."""
    now = time.time() if now is None else now
    with conn:
        _expire(conn, now)
        _prune(conn, now)
    row = conn.execute(
        "SELECT peer, request_id, responded_at IS NOT NULL FROM pairing_requests "
        "WHERE direction='outgoing' AND state='pending' AND next_action_at <= ? "
        "ORDER BY next_action_at, created_at LIMIT 1",
        (now,),
    ).fetchone()
    return None if row is None else (row[0], row[1], bool(row[2]))


def record_outgoing_send(conn, request_id, now=None, retry_seconds=RETRY_SECONDS, poll_seconds=POLL_SECONDS):
    """Count one transmission attempt, whether or not the companion acknowledged it."""
    now = time.time() if now is None else now
    with conn:
        row = conn.execute(
            "SELECT responded_at, sends FROM pairing_requests "
            "WHERE request_id=? AND direction='outgoing' AND state='pending'",
            (request_id,),
        ).fetchone()
        if row is None:
            return
        responded, sends = row[0] is not None, row[1] + 1
        if not responded and sends >= MAX_UNANSWERED_SENDS:
            conn.execute(
                "UPDATE pairing_requests SET state='expired', closed_at=?, next_action_at=0, sends=? "
                "WHERE request_id=?",
                (now, sends, request_id),
            )
            return
        next_action = now + (poll_seconds if responded else retry_seconds)
        conn.execute(
            "UPDATE pairing_requests SET sends=?, next_action_at=? WHERE request_id=?",
            (sends, next_action, request_id),
        )


def list_pending_incoming(conn, now=None):
    """Return (request_id, peer) for incoming requests awaiting an administrator."""
    now = time.time() if now is None else now
    _expire_committed(conn, now)
    return conn.execute(
        "SELECT request_id, peer FROM pairing_requests "
        "WHERE direction='incoming' AND state='pending' ORDER BY created_at"
    ).fetchall()


def list_open_requests(conn):
    """Return (direction, state, request_id, peer) for requests with no handshake outcome yet."""
    return conn.execute(
        "SELECT r.direction, r.state, r.request_id, r.peer FROM pairing_requests r "
        "WHERE r.state IN ('pending', 'accepted') "
        "AND NOT EXISTS (SELECT 1 FROM pairing_handshake_outcomes o WHERE o.request_id=r.request_id) "
        "ORDER BY r.created_at"
    ).fetchall()


def decide_incoming_request(conn, request_id, accept, now=None):
    """Accept or deny a pending incoming request. Returns False if it is not pending.

    The peer learns the decision on its next poll. Acceptance does not add the
    peer to sync, so sync still requires explicit configuration.
    """
    _validate_request_id(request_id)
    now = time.time() if now is None else now
    _expire_committed(conn, now)
    state = "accepted" if accept else "denied"
    with conn:
        cursor = conn.execute(
            "UPDATE pairing_requests SET state=?, responded_at=?, closed_at=?, next_action_at=0 "
            "WHERE request_id=? AND direction='incoming' AND state='pending'",
            (state, now, now, request_id),
        )
    return cursor.rowcount == 1


def receive_request(conn, peer, request_id, now=None):
    """Record an incoming request and return the status to report to the peer.

    Repeated requests from the same peer report the stored state without changing
    it. An incoming request is never accepted automatically.
    """
    peer = normalize_public_key(peer)
    _validate_request_id(request_id)
    now = time.time() if now is None else now
    _expire_committed(conn, now)
    with conn:
        row = conn.execute(
            "SELECT peer, direction, state FROM pairing_requests WHERE request_id=?",
            (request_id,),
        ).fetchone()
        if row is not None:
            if row[0] != peer or row[1] != "incoming":
                raise PairingError("Pairing request ID belongs to another peer or direction")
            if row[2] == "expired":
                raise PairingError("Pairing request has expired")
            return _STATUS_BY_STATE[row[2]]
        total, from_peer = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(peer=?), 0) FROM pairing_requests "
            "WHERE direction='incoming' AND state='pending'",
            (peer,),
        ).fetchone()
        if total >= MAX_PENDING_INCOMING or from_peer >= MAX_PENDING_INCOMING_PER_PEER:
            raise PairingError("Too many pending incoming pairing requests")
        conn.execute(
            "INSERT INTO pairing_requests (request_id, peer, direction, state, created_at, expires_at) "
            "VALUES (?, ?, 'incoming', 'pending', ?, ?)",
            (request_id, peer, now, now + REQUEST_EXPIRY_SECONDS),
        )
    return PairingStatus.PENDING


def receive_status(conn, peer, request_id, status, now=None, poll_seconds=POLL_SECONDS):
    """Apply a remote status to a pending outgoing request.

    Returns False when the request is unknown or already closed. The result is
    the remote peer's report, not verified pairing or trust.
    """
    peer = normalize_public_key(peer)
    _validate_request_id(request_id)
    if not isinstance(status, PairingStatus):
        raise PairingError("Invalid pairing status")
    now = time.time() if now is None else now
    _expire_committed(conn, now)
    with conn:
        row = conn.execute(
            "SELECT peer, direction, state FROM pairing_requests WHERE request_id=?",
            (request_id,),
        ).fetchone()
        if row is None or row[2] != "pending":
            return False
        if row[0] != peer or row[1] != "outgoing":
            raise PairingError("Pairing status does not match the outgoing request")
        if status is PairingStatus.PENDING:
            conn.execute(
                "UPDATE pairing_requests SET responded_at=?, next_action_at=? WHERE request_id=?",
                (now, now + poll_seconds, request_id),
            )
            return True
        state = "accepted" if status is PairingStatus.ACCEPTED else "denied"
        conn.execute(
            "UPDATE pairing_requests SET state=?, responded_at=?, closed_at=?, next_action_at=0 "
            "WHERE request_id=?",
            (state, now, now, request_id),
        )
        return True


def handshake_candidates(conn):
    """Return (request_id, peer) for accepted requests in either direction without a handshake outcome.

    Outgoing requests come first, then creation order. Only the node with the lower
    public key starts a handshake, so this list is the lower node's choice of work.
    """
    return conn.execute(
        "SELECT r.request_id, r.peer FROM pairing_requests r "
        "WHERE r.state='accepted' "
        "AND NOT EXISTS (SELECT 1 FROM pairing_handshake_outcomes o WHERE o.request_id=r.request_id) "
        "ORDER BY r.direction='outgoing' DESC, r.created_at"
    ).fetchall()


def responder_handshake_open(conn, peer, request_id, now=None):
    """Return True when this node may answer a handshake that the peer started for request_id.

    An incoming request must be accepted. An outgoing request may be pending or accepted:
    the peer only starts after its own side accepted the request, so the MSG1 is the
    first proof that the pairing went through. A pending outgoing request is then
    promoted to accepted.
    """
    peer = normalize_public_key(peer)
    _validate_request_id(request_id)
    now = time.time() if now is None else now
    row = conn.execute(
        "SELECT r.direction, r.state FROM pairing_requests r "
        "WHERE r.request_id=? AND r.peer=? "
        "AND NOT EXISTS (SELECT 1 FROM pairing_handshake_outcomes o WHERE o.request_id=r.request_id)",
        (request_id, peer),
    ).fetchone()
    if row is None:
        return False
    direction, state = row
    if direction == "incoming":
        return state == "accepted"
    if state not in ("pending", "accepted"):
        return False
    if state == "pending":
        with conn:
            conn.execute(
                "UPDATE pairing_requests SET state='accepted', responded_at=?, closed_at=?, next_action_at=0 "
                "WHERE request_id=? AND state='pending'",
                (now, now, request_id),
            )
    return True


def close_competing_requests(conn, peer, request_id, now=None):
    """Expire every other open request for a peer after one of them completed a handshake."""
    peer = normalize_public_key(peer)
    now = time.time() if now is None else now
    with conn:
        conn.execute(
            "UPDATE pairing_requests SET state='expired', closed_at=?, next_action_at=0 "
            "WHERE peer=? AND request_id<>? AND state IN ('pending', 'accepted')",
            (now, peer, request_id),
        )


def close_open_requests_for_peer(conn, peer, now=None):
    """Close every open request for a peer so a later handshake needs a new approval.

    Pending requests stop being polled, and accepted requests that have not
    produced a handshake outcome are marked failed so they never start.
    """
    peer = normalize_public_key(peer)
    now = time.time() if now is None else now
    with conn:
        conn.execute(
            "INSERT OR IGNORE INTO pairing_handshake_outcomes (request_id, peer, state, updated_at) "
            "SELECT r.request_id, r.peer, 'failed', ? FROM pairing_requests r "
            "WHERE r.peer=? AND r.state IN ('pending', 'accepted') "
            "AND NOT EXISTS (SELECT 1 FROM pairing_handshake_outcomes o WHERE o.request_id=r.request_id)",
            (now, peer),
        )
        conn.execute(
            "UPDATE pairing_requests SET state='expired', closed_at=?, next_action_at=0 "
            "WHERE peer=? AND state IN ('pending', 'accepted')",
            (now, peer),
        )


def record_handshake_outcome(conn, peer, request_id, state, now=None):
    """Persist a terminal handshake outcome so that a completed or failed handshake never restarts."""
    if state not in ("complete", "failed"):
        raise PairingError("Invalid handshake outcome")
    peer = normalize_public_key(peer)
    _validate_request_id(request_id)
    now = time.time() if now is None else now
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO pairing_handshake_outcomes (request_id, peer, state, updated_at) "
            "VALUES (?, ?, ?, ?)",
            (request_id, peer, state, now),
        )
