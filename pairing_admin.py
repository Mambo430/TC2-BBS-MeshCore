import re

from pairing_store import (
    close_open_requests_for_peer, create_outgoing_request, decide_incoming_request,
    list_pending_incoming, new_request_id,
)
from sync_store import load_handshake_secrets, revoke_handshake_peer


ADMIN_COMMANDS = ("pr", "pa", "pd", "pi", "pv")
USAGE = "Usage: pr | pa <id> | pd <id> | pi <peer key prefix> | pv <peer key prefix>"
_HEX_PREFIX = re.compile(r"[0-9a-f]{8,64}")
_LIST_LIMIT = 5


def admin_command_reply(conn, text, pinned_peers):
    """Return the reply to an administrator command, or None if text is not one.

    Commands are: pr (list pending incoming requests), pa/pd <id> (accept or deny),
    pi <key prefix> (start an outgoing request to a pinned peer), and
    pv <key prefix> (revoke a handshake-derived sync secret). IDs and key
    prefixes must match exactly one entry.
    """
    parts = text.strip().lower().split()
    if not parts or parts[0] not in ADMIN_COMMANDS:
        return None
    command = parts[0]
    if command == "pr" and len(parts) == 1:
        return _list_pending(conn)
    if len(parts) == 2 and command in ("pa", "pd", "pi", "pv") and _HEX_PREFIX.fullmatch(parts[1]):
        if command == "pi":
            return _initiate(conn, parts[1], pinned_peers)
        if command == "pv":
            return _revoke(conn, parts[1])
        return _decide(conn, parts[1], accept=command == "pa")
    return USAGE


def _list_pending(conn):
    rows = list_pending_incoming(conn)
    if not rows:
        return "No pending pairing requests"
    lines = [f"{request_id[:8]} {peer[:8]}" for request_id, peer in rows[:_LIST_LIMIT]]
    if len(rows) > _LIST_LIMIT:
        lines.append(f"...and {len(rows) - _LIST_LIMIT} more")
    return "\n".join(lines)


def _decide(conn, prefix, accept):
    matches = [request_id for request_id, _ in list_pending_incoming(conn) if request_id.startswith(prefix)]
    if len(matches) != 1:
        return "No unique pending request matches that ID"
    if not decide_incoming_request(conn, matches[0], accept):
        return "That request is no longer pending"
    return f"Request {matches[0][:8]} {'accepted' if accept else 'denied'}"


def _initiate(conn, prefix, pinned_peers):
    matches = [peer for peer in pinned_peers if peer.startswith(prefix)]
    if len(matches) != 1:
        return "No unique pinned peer matches that key prefix"
    create_outgoing_request(conn, matches[0], new_request_id())
    return f"Pairing request queued for {matches[0][:12]}"


def _revoke(conn, prefix):
    matches = [peer for peer in load_handshake_secrets(conn) if peer.startswith(prefix)]
    if len(matches) != 1:
        return "No unique handshake-paired peer matches that key prefix"
    revoke_handshake_peer(conn, matches[0])
    close_open_requests_for_peer(conn, matches[0])
    return f"Sync revoked for {matches[0][:12]}"
