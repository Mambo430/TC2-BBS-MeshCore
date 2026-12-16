import hashlib
import json
import time

from identities import normalize_public_key
from sync_protocol import MAX_MESSAGE_BYTES, DataFrame, ProtocolError


PART_TTL = 24 * 60 * 60
MAX_INFLIGHT_PER_PEER = 4
RETRY_SECONDS = 120


class SyncError(ValueError):
    pass


def initialize_sync(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS sync_peers (peer TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS sync_secrets (
            peer TEXT PRIMARY KEY, secret BLOB NOT NULL CHECK (length(secret) = 32),
            established_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sync_guard (id INTEGER PRIMARY KEY CHECK(id = 1), receiving INTEGER NOT NULL);
        INSERT OR IGNORE INTO sync_guard VALUES (1, 0);
        CREATE TABLE IF NOT EXISTS sync_outbox (
            peer TEXT NOT NULL, event_id TEXT NOT NULL, payload TEXT NOT NULL,
            next_part INTEGER NOT NULL DEFAULT 0, due REAL NOT NULL DEFAULT 0,
            PRIMARY KEY (peer, event_id)
        );
        CREATE TABLE IF NOT EXISTS sync_fragments (
            peer TEXT NOT NULL, event_id TEXT NOT NULL, part INTEGER NOT NULL,
            total INTEGER NOT NULL, data BLOB NOT NULL, received_at REAL NOT NULL,
            PRIMARY KEY (peer, event_id, part)
        );
        CREATE TABLE IF NOT EXISTS sync_received (
            peer TEXT NOT NULL, event_id TEXT NOT NULL, total INTEGER NOT NULL,
            part_hashes BLOB NOT NULL,
            PRIMARY KEY (peer, event_id)
        );
        CREATE TABLE IF NOT EXISTS sync_tombstones (
            kind TEXT NOT NULL, record_id TEXT NOT NULL, PRIMARY KEY (kind, record_id)
        );
    """)
    for kind, table, fields in (
        ("bulletin", "bulletins", ("board", "sender_short_name", "date", "subject", "content")),
        ("mail", "mail", ("sender", "sender_short_name", "recipient", "date", "subject", "content")),
    ):
        values = ", ".join(f"'{field}', NEW.{field}" for field in fields)
        payload = f"json_object('v', 1, 'kind', '{kind}', 'action', 'put', 'id', NEW.unique_id, {values})"
        delete = f"json_object('v', 1, 'kind', '{kind}', 'action', 'delete', 'id', OLD.unique_id)"
        conn.executescript(f"""
            CREATE TRIGGER IF NOT EXISTS sync_{table}_insert_check BEFORE INSERT ON {table}
            WHEN (SELECT receiving FROM sync_guard WHERE id=1) = 0 AND EXISTS (SELECT 1 FROM sync_peers)
            BEGIN
                SELECT CASE WHEN length(CAST(NEW.unique_id AS BLOB)) NOT BETWEEN 1 AND 128
                    THEN RAISE(ABORT, 'Invalid synchronization record identity') END;
                SELECT CASE WHEN length(CAST({payload} AS BLOB)) > {MAX_MESSAGE_BYTES}
                    THEN RAISE(ABORT, 'Record exceeds synchronization size limit') END;
                SELECT CASE WHEN EXISTS (SELECT 1 FROM {table} WHERE unique_id = NEW.unique_id)
                    OR EXISTS (SELECT 1 FROM sync_tombstones WHERE kind = '{kind}' AND record_id = NEW.unique_id)
                    THEN RAISE(ABORT, 'Record identity already exists or was deleted') END;
            END;
            CREATE TRIGGER IF NOT EXISTS sync_{table}_delete_check BEFORE DELETE ON {table}
            WHEN (SELECT receiving FROM sync_guard WHERE id=1) = 0 AND EXISTS (SELECT 1 FROM sync_peers)
            BEGIN
                SELECT CASE WHEN length(CAST(OLD.unique_id AS BLOB)) NOT BETWEEN 1 AND 128
                    THEN RAISE(ABORT, 'Invalid synchronization record identity') END;
            END;
            CREATE TRIGGER IF NOT EXISTS sync_{table}_insert AFTER INSERT ON {table}
            WHEN (SELECT receiving FROM sync_guard WHERE id=1) = 0
            BEGIN
                INSERT INTO sync_outbox(peer, event_id, payload)
                    SELECT peer, lower(hex(randomblob(16))), {payload} FROM sync_peers;
            END;
            CREATE TRIGGER IF NOT EXISTS sync_{table}_delete AFTER DELETE ON {table}
            WHEN (SELECT receiving FROM sync_guard WHERE id=1) = 0
            BEGIN
                INSERT OR IGNORE INTO sync_tombstones(kind, record_id) VALUES ('{kind}', OLD.unique_id);
                INSERT INTO sync_outbox(peer, event_id, payload)
                    SELECT peer, lower(hex(randomblob(16))), {delete} FROM sync_peers;
            END;
        """)


def configure_peers(conn, peers):
    """Replace the manually configured peers. Handshake-derived peers are kept as they are."""
    normalized = [normalize_public_key(peer) for peer in peers]
    with conn:
        overlap = [
            peer for peer in normalized
            if conn.execute("SELECT 1 FROM sync_secrets WHERE peer=?", (peer,)).fetchone()
        ]
        if overlap:
            raise SyncError(f"Configured sync peer {overlap[0][:12]} is already paired; remove it from configuration")
        conn.execute("DELETE FROM sync_peers WHERE peer NOT IN (SELECT peer FROM sync_secrets)")
        conn.executemany("INSERT INTO sync_peers(peer) VALUES (?)", ((peer,) for peer in normalized))


def activate_handshake_peer(conn, peer, secret, now=None):
    """Store a handshake-derived secret and enable sync with the peer.

    Returns False and changes nothing when the peer is configured by hand, so a
    manual secret is never replaced by a handshake secret.
    """
    peer = normalize_public_key(peer)
    if not isinstance(secret, bytes) or len(secret) != 32:
        raise SyncError("Invalid sync secret")
    now = time.time() if now is None else now
    with conn:
        manual = conn.execute(
            "SELECT 1 FROM sync_peers p WHERE p.peer=? "
            "AND NOT EXISTS (SELECT 1 FROM sync_secrets s WHERE s.peer=p.peer)",
            (peer,),
        ).fetchone()
        if manual:
            return False
        conn.execute(
            "INSERT OR REPLACE INTO sync_secrets(peer, secret, established_at) VALUES (?, ?, ?)",
            (peer, secret, now),
        )
        conn.execute("INSERT OR IGNORE INTO sync_peers(peer) VALUES (?)", (peer,))
    return True


def load_handshake_secrets(conn):
    return {peer: bytes(secret) for peer, secret in conn.execute("SELECT peer, secret FROM sync_secrets")}


def list_sync_peers(conn):
    """Return (peer, handshake_derived) for every peer that sync is configured with."""
    return conn.execute(
        "SELECT p.peer, EXISTS (SELECT 1 FROM sync_secrets s WHERE s.peer=p.peer) "
        "FROM sync_peers p ORDER BY p.peer"
    ).fetchall()


def revoke_handshake_peer(conn, peer):
    """Remove a handshake-derived secret and stop syncing with that peer.

    Returns False for manually configured peers and for unknown peers.
    """
    peer = normalize_public_key(peer)
    with conn:
        cursor = conn.execute("DELETE FROM sync_secrets WHERE peer=?", (peer,))
        if cursor.rowcount == 0:
            return False
        conn.execute("DELETE FROM sync_peers WHERE peer=?", (peer,))
    return True


def next_pending(conn, peers, now=None):
    if not peers:
        return None
    placeholders = ",".join("?" for _ in peers)
    return conn.execute(
        f"SELECT peer, event_id, payload, next_part FROM sync_outbox "
        f"WHERE peer IN ({placeholders}) AND due <= ? ORDER BY due, rowid LIMIT 1",
        (*peers, time.time() if now is None else now),
    ).fetchone()


def mark_part_sent(conn, peer, event_id, part, total, now=None):
    due = (time.time() if now is None else now) + RETRY_SECONDS if part + 1 == total else 0
    next_part = 0 if part + 1 == total else part + 1
    with conn:
        conn.execute(
            "UPDATE sync_outbox SET next_part=?, due=? WHERE peer=? AND event_id=? AND next_part=?",
            (next_part, due, peer, event_id, part),
        )


def defer_pending(conn, peer, event_id, now=None):
    with conn:
        conn.execute(
            "UPDATE sync_outbox SET due=? WHERE peer=? AND event_id=?",
            ((time.time() if now is None else now) + RETRY_SECONDS, peer, event_id),
        )


def acknowledge(conn, peer, event_id):
    with conn:
        return conn.execute(
            "DELETE FROM sync_outbox WHERE peer=? AND event_id=?", (peer, event_id)
        ).rowcount == 1


def _event(payload):
    try:
        event = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise SyncError("Invalid event encoding") from error
    if not isinstance(event, dict) or type(event.get("v")) is not int or event["v"] != 1:
        raise SyncError("Unsupported event version")
    kind, action, record_id = event.get("kind"), event.get("action"), event.get("id")
    if kind not in ("mail", "bulletin") or action not in ("put", "delete"):
        raise SyncError("Invalid event type")
    if not isinstance(record_id, str) or not record_id:
        raise SyncError("Invalid record identity")
    fields = {
        "mail": ("sender", "sender_short_name", "recipient", "date", "subject", "content"),
        "bulletin": ("board", "sender_short_name", "date", "subject", "content"),
    }[kind]
    expected = {"v", "kind", "action", "id"} | (set(fields) if action == "put" else set())
    if set(event) != expected or any(not isinstance(event[field], str) for field in expected - {"v"}):
        raise SyncError("Invalid event fields")
    try:
        encoded = {field: event[field].encode("utf-8") for field in expected - {"v"}}
    except UnicodeEncodeError as error:
        raise SyncError("Invalid Unicode in event") from error
    if len(encoded["id"]) > 128:
        raise SyncError("Invalid record identity")
    if kind == "mail" and action == "put":
        try:
            if normalize_public_key(event["sender"]) != event["sender"] or normalize_public_key(event["recipient"]) != event["recipient"]:
                raise SyncError("Noncanonical mail identity")
        except ValueError as error:
            raise SyncError("Invalid mail identity") from error
    return event, fields


def _apply(conn, payload):
    event, fields = _event(payload)
    kind, action, record_id = event["kind"], event["action"], event["id"]
    table = {"mail": "mail", "bulletin": "bulletins"}[kind]
    if action == "delete":
        conn.execute("INSERT OR IGNORE INTO sync_tombstones VALUES (?, ?)", (kind, record_id))
        conn.execute(f"DELETE FROM {table} WHERE unique_id=?", (record_id,))
        return
    if conn.execute(
        "SELECT 1 FROM sync_tombstones WHERE kind=? AND record_id=?", (kind, record_id)
    ).fetchone():
        return
    columns = ", ".join(fields)
    values = tuple(event[field] for field in fields)
    rows = conn.execute(f"SELECT {columns} FROM {table} WHERE unique_id=?", (record_id,)).fetchall()
    if rows:
        if any(tuple(row) != values for row in rows):
            raise SyncError("Conflicting record identity")
        return
    placeholders = ", ".join("?" for _ in range(len(fields) + 1))
    conn.execute(
        f"INSERT INTO {table} ({columns}, unique_id) VALUES ({placeholders})", (*values, record_id)
    )


def receive_part(conn, peer, frame, now=None):
    if not isinstance(frame, DataFrame):
        raise ProtocolError("Expected a data frame")
    now = time.time() if now is None else now
    with conn:
        received = conn.execute(
            "SELECT total, part_hashes FROM sync_received WHERE peer=? AND event_id=?", (peer, frame.event_id)
        ).fetchone()
        if received:
            part_hash = hashlib.sha256(frame.data).digest()[:16]
            if received[0] != frame.total or received[1][frame.index * 16:(frame.index + 1) * 16] != part_hash:
                raise SyncError("Conflicting completed event")
            return True
        conn.execute("DELETE FROM sync_fragments WHERE received_at < ?", (now - PART_TTL,))
        previous = conn.execute(
            "SELECT total FROM sync_fragments WHERE peer=? AND event_id=? LIMIT 1", (peer, frame.event_id)
        ).fetchone()
        if previous is None:
            count = conn.execute(
                "SELECT COUNT(DISTINCT event_id) FROM sync_fragments WHERE peer=?", (peer,)
            ).fetchone()[0]
            if count >= MAX_INFLIGHT_PER_PEER:
                raise SyncError("Too many incomplete events from peer")
        elif previous[0] != frame.total:
            raise SyncError("Inconsistent part count")
        stored = conn.execute(
            "SELECT data FROM sync_fragments WHERE peer=? AND event_id=? AND part=?",
            (peer, frame.event_id, frame.index),
        ).fetchone()
        if stored is not None and stored[0] != frame.data:
            raise SyncError("Conflicting event part")
        conn.execute(
            "INSERT OR IGNORE INTO sync_fragments VALUES (?, ?, ?, ?, ?, ?)",
            (peer, frame.event_id, frame.index, frame.total, frame.data, now),
        )
        parts = conn.execute(
            "SELECT part, data FROM sync_fragments WHERE peer=? AND event_id=? ORDER BY part",
            (peer, frame.event_id),
        ).fetchall()
        if len(parts) != frame.total:
            return False
        if [row[0] for row in parts] != list(range(frame.total)):
            raise SyncError("Missing event part")
        payload = b"".join(row[1] for row in parts)
        if len(payload) > MAX_MESSAGE_BYTES:
            raise SyncError("Event exceeds size limit")
        conn.execute("UPDATE sync_guard SET receiving=1 WHERE id=1")
        _apply(conn, payload)
        conn.execute("UPDATE sync_guard SET receiving=0 WHERE id=1")
        conn.execute(
            "INSERT INTO sync_received VALUES (?, ?, ?, ?)",
            (peer, frame.event_id, frame.total, b"".join(hashlib.sha256(row[1]).digest()[:16] for row in parts)),
        )
        conn.execute("DELETE FROM sync_fragments WHERE peer=? AND event_id=?", (peer, frame.event_id))
        return True
