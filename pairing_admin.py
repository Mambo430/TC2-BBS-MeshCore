import re

from pairing_store import (
    close_open_requests_for_peer, create_outgoing_request, decide_incoming_request,
    list_open_requests, list_pending_incoming, new_request_id,
)
from sync_store import list_sync_peers, load_handshake_secrets, revoke_handshake_peer


ADMIN_COMMANDS = ("pr", "pa", "pd", "pi", "pv", "ps")
USAGE = "Usage: pr | ps | pa <id> | pd <id> | pi <peer key prefix> | pv <peer key prefix>"
_HEX_PREFIX = re.compile(r"[0-9a-f]{8,64}")
_LIST_LIMIT = 5


def admin_command_reply(conn, text, pinned_peers):
    """Return the reply to an administrator command, or None if text is not one.

    Commands are: pr (list pending incoming requests), ps (show open requests and
    sync peers), pa/pd <id> (accept or deny), pi <key prefix> (start an outgoing
    request to a pinned peer), and pv <key prefix> (revoke a handshake-derived sync
    secret). IDs and key prefixes must match exactly one entry.
    """
    parts = text.strip().lower().split()
    if not parts or parts[0] not in ADMIN_COMMANDS:
        return None
    command = parts[0]
    if command == "pr" and len(parts) == 1:
        return _list_pending(conn)
    if command == "ps" and len(parts) == 1:
        return _status(conn)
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


def _status(conn):
    # Lines are kept short: each reply is sent as one direct message, split by the transport.
    lines = []
    rows = list_open_requests(conn)
    for direction, state, request_id, peer in rows[:_LIST_LIMIT]:
        lines.append(f"{'in' if direction == 'incoming' else 'out'} {state} {request_id[:8]} {peer[:8]}")
    if len(rows) > _LIST_LIMIT:
        lines.append(f"...and {len(rows) - _LIST_LIMIT} more requests")
    peers = list_sync_peers(conn)
    for peer, handshake_derived in peers[:_LIST_LIMIT]:
        lines.append(f"sync {'handshake' if handshake_derived else 'manual'} {peer[:8]}")
    if len(peers) > _LIST_LIMIT:
        lines.append(f"...and {len(peers) - _LIST_LIMIT} more peers")
    return "\n".join(lines) or "No open requests and no sync peers"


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
    peers = set(load_handshake_secrets(conn)) | {row[3] for row in list_open_requests(conn)}
    matches = [peer for peer in peers if peer.startswith(prefix)]
    if len(matches) != 1:
        return "No unique paired or pending peer matches that key prefix"
    revoke_handshake_peer(conn, matches[0])
    close_open_requests_for_peer(conn, matches[0])
    return f"Sync revoked and open requests closed for {matches[0][:12]}"
