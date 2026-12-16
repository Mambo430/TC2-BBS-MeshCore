import os
import sqlite3
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from meshcore import EventType
from meshcore.events import Event

import db_operations
from discovery_protocol import PairingStatus, pairing_request_frame
from meshcore_transport import MeshCoreTransport
from sync_store import configure_peers
from pairing_admin import admin_command_reply
from pairing_store import (
    HISTORY_SECONDS, MAX_PENDING_INCOMING_PER_PEER, MAX_UNANSWERED_SENDS, PairingError,
    POLL_SECONDS, REQUEST_EXPIRY_SECONDS, create_outgoing_request, decide_incoming_request,
    initialize_pairing, next_outgoing_request, receive_request, receive_status, record_handshake_outcome,
    record_outgoing_send,
)


PEER = "ab" * 32
OTHER = "cd" * 32
REQUEST = "1" * 32
REQUEST_2 = "2" * 32


class PairingStoreTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        initialize_pairing(self.conn)

    def tearDown(self):
        self.conn.close()

    def state(self, request_id):
        return self.conn.execute(
            "SELECT state FROM pairing_requests WHERE request_id=?", (request_id,)
        ).fetchone()[0]

    def test_duplicate_outgoing_request_is_suppressed_until_denied(self):
        self.assertEqual(create_outgoing_request(self.conn, PEER, REQUEST, now=0), REQUEST)
        self.assertEqual(create_outgoing_request(self.conn, PEER, REQUEST_2, now=1), REQUEST)
        receive_status(self.conn, PEER, REQUEST, PairingStatus.DENIED, now=2)
        self.assertEqual(create_outgoing_request(self.conn, PEER, REQUEST_2, now=3), REQUEST_2)

    def test_repairing_is_allowed_after_handshake_outcome(self):
        self.assertEqual(create_outgoing_request(self.conn, PEER, REQUEST, now=0), REQUEST)
        record_handshake_outcome(self.conn, PEER, REQUEST, "failed", now=1)
        self.assertEqual(create_outgoing_request(self.conn, PEER, REQUEST_2, now=2), REQUEST_2)

    def test_unanswered_request_expires_after_bounded_sends(self):
        create_outgoing_request(self.conn, PEER, REQUEST, now=0)
        for attempt in range(MAX_UNANSWERED_SENDS):
            item = next_outgoing_request(self.conn, now=attempt * 3600)
            self.assertEqual(item, (PEER, REQUEST, False))
            record_outgoing_send(self.conn, REQUEST, now=attempt * 3600)
        self.assertEqual(self.state(REQUEST), "expired")
        self.assertIsNone(next_outgoing_request(self.conn, now=10**9))

    def test_configured_intervals_replace_defaults(self):
        create_outgoing_request(self.conn, PEER, REQUEST, now=0)
        record_outgoing_send(self.conn, REQUEST, now=0, retry_seconds=60)
        self.assertEqual(next_outgoing_request(self.conn, now=59), None)
        self.assertEqual(next_outgoing_request(self.conn, now=60), (PEER, REQUEST, False))
        receive_status(self.conn, PEER, REQUEST, PairingStatus.PENDING, now=60, poll_seconds=30)
        self.assertEqual(next_outgoing_request(self.conn, now=89), None)
        self.assertEqual(next_outgoing_request(self.conn, now=90), (PEER, REQUEST, True))

    def test_pending_response_polls_without_send_limit_and_decision_is_final(self):
        create_outgoing_request(self.conn, PEER, REQUEST, now=0)
        self.assertTrue(receive_status(self.conn, PEER, REQUEST, PairingStatus.PENDING, now=10))
        polls = 0
        for poll in range(1, MAX_UNANSWERED_SENDS + 5):
            now = 10 + poll * POLL_SECONDS
            if next_outgoing_request(self.conn, now=now):
                record_outgoing_send(self.conn, REQUEST, now=now)
                polls += 1
        self.assertEqual(polls, MAX_UNANSWERED_SENDS + 4)
        self.assertEqual(self.state(REQUEST), "pending")
        self.assertIsNone(next_outgoing_request(self.conn, now=20))

        self.assertTrue(receive_status(self.conn, PEER, REQUEST, PairingStatus.ACCEPTED, now=100))
        self.assertFalse(receive_status(self.conn, PEER, REQUEST, PairingStatus.DENIED, now=101))
        self.assertEqual(self.state(REQUEST), "accepted")

    def test_status_from_another_peer_is_rejected_without_change(self):
        create_outgoing_request(self.conn, PEER, REQUEST, now=0)
        with self.assertRaises(PairingError):
            receive_status(self.conn, OTHER, REQUEST, PairingStatus.ACCEPTED, now=1)
        self.assertEqual(self.state(REQUEST), "pending")
        self.assertFalse(receive_status(self.conn, PEER, REQUEST_2, PairingStatus.ACCEPTED, now=1))

    def test_incoming_duplicates_report_state_and_ids_cannot_be_reused(self):
        self.assertEqual(receive_request(self.conn, PEER, REQUEST, now=0), PairingStatus.PENDING)
        self.assertEqual(receive_request(self.conn, PEER, REQUEST, now=1), PairingStatus.PENDING)
        with self.assertRaises(PairingError):
            receive_request(self.conn, OTHER, REQUEST, now=2)
        for index in range(MAX_PENDING_INCOMING_PER_PEER - 1):
            receive_request(self.conn, PEER, f"{index + 3:032x}", now=3)
        with self.assertRaises(PairingError):
            receive_request(self.conn, PEER, "f" * 32, now=4)

    def test_pending_requests_expire_and_closed_history_is_pruned(self):
        create_outgoing_request(self.conn, PEER, REQUEST, now=0)
        receive_request(self.conn, OTHER, REQUEST_2, now=0)
        with self.assertRaises(PairingError):
            receive_request(self.conn, OTHER, REQUEST_2, now=REQUEST_EXPIRY_SECONDS)
        self.assertEqual(self.state(REQUEST), "expired")
        self.assertEqual(self.state(REQUEST_2), "expired")
        self.assertIsNone(next_outgoing_request(self.conn, now=HISTORY_SECONDS * 2))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM pairing_requests").fetchone()[0], 0)

    def test_requests_survive_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "bbs.db")
            first = sqlite3.connect(path)
            initialize_pairing(first)
            create_outgoing_request(first, PEER, REQUEST, now=0)
            receive_status(first, PEER, REQUEST, PairingStatus.PENDING, now=1)
            first.close()
            second = sqlite3.connect(path)
            initialize_pairing(second)
            self.assertEqual(create_outgoing_request(second, PEER, REQUEST_2, now=2), REQUEST)
            second.close()


    def test_administrator_decision_is_reported_on_next_poll(self):
        receive_request(self.conn, PEER, REQUEST)
        self.assertTrue(decide_incoming_request(self.conn, REQUEST, accept=True))
        self.assertEqual(receive_request(self.conn, PEER, REQUEST), PairingStatus.ACCEPTED)
        self.assertFalse(decide_incoming_request(self.conn, REQUEST, accept=False))
        self.assertEqual(self.state(REQUEST), "accepted")


class PairingAdminTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        initialize_pairing(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_commands_resolve_unique_request_ids_and_pinned_keys(self):
        receive_request(self.conn, PEER, REQUEST)
        self.assertIn(REQUEST[:8], admin_command_reply(self.conn, "pr", [PEER]))
        self.assertIn("Usage", admin_command_reply(self.conn, "pa 1111", [PEER]))
        self.assertIn("accepted", admin_command_reply(self.conn, f"pa {REQUEST[:8]}", [PEER]))
        self.assertEqual(admin_command_reply(self.conn, "pr", [PEER]), "No pending pairing requests")
        self.assertIsNone(admin_command_reply(self.conn, "hello", [PEER]))

    def test_deny_and_initiate_only_target_pinned_peers(self):
        receive_request(self.conn, PEER, REQUEST)
        self.assertIn("denied", admin_command_reply(self.conn, f"pd {REQUEST[:8]}", [PEER]))
        self.assertEqual(self.state(REQUEST), "denied")
        self.assertIn("queued", admin_command_reply(self.conn, f"pi {PEER[:8]}", [PEER]))
        self.assertIn("No unique pinned peer", admin_command_reply(self.conn, f"pi {OTHER[:8]}", [PEER]))
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM pairing_requests WHERE direction='outgoing' AND peer=?", (PEER,)
        ).fetchone()[0], 1)

    def initialize_sync_tables(self):
        with patch("db_operations.get_db_connection", return_value=self.conn):
            db_operations.initialize_database()

    def test_status_lists_open_requests_and_sync_peers(self):
        self.initialize_sync_tables()
        receive_request(self.conn, PEER, REQUEST)
        configure_peers(self.conn, [OTHER])
        status = admin_command_reply(self.conn, "ps", [PEER])
        self.assertIn(f"in pending {REQUEST[:8]} {PEER[:8]}", status)
        self.assertIn(f"sync manual {OTHER[:8]}", status)
        for line in status.split("\n"):
            self.assertLessEqual(len(line.encode()), 120)

    def test_status_reports_empty_state(self):
        self.initialize_sync_tables()
        self.assertEqual(admin_command_reply(self.conn, "ps", [PEER]), "No open requests and no sync peers")

    def state(self, request_id):
        return self.conn.execute(
            "SELECT state FROM pairing_requests WHERE request_id=?", (request_id,)
        ).fetchone()[0]


class PairingTransportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        initialize_pairing(self.conn)
        self.patch = patch("meshcore_transport.get_db_connection", return_value=self.conn)
        self.patch.start()
        self.radio = AsyncMock()
        self.radio.commands.send_msg_with_retry.return_value = Event(EventType.MSG_SENT, {})

    def tearDown(self):
        self.patch.stop()
        self.conn.close()

    async def test_incoming_request_is_stored_and_answered_pending(self):
        transport = MeshCoreTransport("/dev/fake", discovery_enabled=True, pairing_peers=[PEER])
        await transport.receive_pairing(self.radio, {"public_key": PEER}, PEER, pairing_request_frame(REQUEST))
        self.assertEqual(self.conn.execute("SELECT state FROM pairing_requests").fetchone()[0], "pending")
        sent = self.radio.commands.send_msg_with_retry.call_args.args[1]
        self.assertEqual(sent, f"~BH1|S|{REQUEST}|P")

    async def test_pairing_frames_are_ignored_when_discovery_is_disabled(self):
        transport = MeshCoreTransport("/dev/fake", discovery_enabled=False)
        await transport.receive_pairing(self.radio, {"public_key": PEER}, PEER, pairing_request_frame(REQUEST))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM pairing_requests").fetchone()[0], 0)
        self.radio.commands.send_msg_with_retry.assert_not_called()
