import sqlite3
import unittest
from unittest.mock import patch

import db_operations
from discovery_protocol import PairingStatus
from pairing_admin import admin_command_reply
from pairing_store import (
    accepted_outgoing_handshakes, create_outgoing_request, receive_status,
)
from sync_protocol import MAX_MESSAGE_BYTES, data_frames, parse_frame
from sync_store import (
    SyncError, acknowledge, activate_handshake_peer, configure_peers, load_handshake_secrets,
    mark_part_sent, next_pending, receive_part, revoke_handshake_peer,
)


ALICE = "ab" * 32
BOB = "cd" * 32
CAROL = "ef" * 32
SECRET = bytes(range(32))


class SyncStoreTests(unittest.TestCase):
    def setUp(self):
        self.a = sqlite3.connect(":memory:")
        self.b = sqlite3.connect(":memory:")
        for conn in (self.a, self.b):
            with patch("db_operations.get_db_connection", return_value=conn):
                db_operations.initialize_database()
        configure_peers(self.a, [BOB])
        configure_peers(self.b, [ALICE, CAROL])

    def test_handshake_secret_survives_manual_reconfiguration(self):
        dave = "12" * 32
        self.assertTrue(activate_handshake_peer(self.a, dave, SECRET))
        configure_peers(self.a, [BOB])
        self.assertEqual(load_handshake_secrets(self.a), {dave: SECRET})

    def test_manual_peer_is_never_replaced_by_handshake_secret(self):
        self.assertFalse(activate_handshake_peer(self.b, ALICE, SECRET))
        self.assertEqual(load_handshake_secrets(self.b), {})

    def test_configuring_a_handshake_peer_by_hand_is_refused(self):
        dave = "12" * 32
        activate_handshake_peer(self.a, dave, SECRET)
        with self.assertRaises(SyncError):
            configure_peers(self.a, [dave])

    def test_revocation_removes_handshake_peer_but_not_manual_peer(self):
        dave = "12" * 32
        activate_handshake_peer(self.a, dave, SECRET)
        self.assertIn("revoked", admin_command_reply(self.a, f"pv {dave[:8]}", []))
        self.assertEqual(load_handshake_secrets(self.a), {})
        self.assertNotIn(dave, [row[0] for row in self.a.execute("SELECT peer FROM sync_peers")])
        self.assertFalse(revoke_handshake_peer(self.a, BOB))

    def test_revocation_closes_open_pairing_requests_for_that_peer(self):
        dave = "12" * 32
        request_id = "a1" * 16
        create_outgoing_request(self.a, dave, request_id)
        receive_status(self.a, dave, request_id, PairingStatus.ACCEPTED)
        self.assertEqual(accepted_outgoing_handshakes(self.a), [(request_id, dave)])
        activate_handshake_peer(self.a, dave, SECRET)
        admin_command_reply(self.a, f"pv {dave[:8]}", [])
        self.assertEqual(accepted_outgoing_handshakes(self.a), [])

    def test_revocation_closes_pending_request_even_without_secret(self):
        dave = "12" * 32
        request_id = "b2" * 16
        create_outgoing_request(self.a, dave, request_id)
        self.assertIn("closed", admin_command_reply(self.a, f"pv {dave[:8]}", []))
        self.assertEqual(self.a.execute(
            "SELECT state FROM pairing_requests WHERE request_id=?", (request_id,)).fetchone()[0], "expired")
        self.assertEqual(accepted_outgoing_handshakes(self.a), [])

    def tearDown(self):
        self.a.close()
        self.b.close()

    def add_mail(self, conn, subject="Hi", content="Message"):
        with patch("db_operations.get_db_connection", return_value=conn):
            return db_operations.add_mail(ALICE, "Alice", BOB, subject, content, [], None)

    def deliver(self, item, sender=ALICE, receiver=BOB, conn=None, reverse=False):
        conn = self.b if conn is None else conn
        _, event_id, payload, _ = item
        frames = data_frames(event_id, payload.encode(), SECRET, sender, receiver)
        if reverse:
            frames.reverse()
        results = [
            receive_part(conn, sender, parse_frame(frame, SECRET, sender, receiver))
            for frame in frames
        ]
        return results

    def test_existing_records_are_not_backfilled(self):
        configure_peers(self.a, [])
        self.add_mail(self.a)
        configure_peers(self.a, [BOB])
        self.assertIsNone(next_pending(self.a, [BOB]))
        self.add_mail(self.a)
        self.assertIsNotNone(next_pending(self.a, [BOB]))

    def test_mail_reassembles_out_of_order_idempotently_without_forwarding(self):
        self.add_mail(self.a, content="Unicode 😀 " * 20)
        item = next_pending(self.a, [BOB])
        self.assertTrue(self.deliver(item, reverse=True)[-1])
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 1)
        self.assertTrue(self.deliver(item)[0])
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 1)
        self.assertIsNone(next_pending(self.b, [ALICE, CAROL]))
        self.assertTrue(acknowledge(self.a, BOB, item[1]))
        self.assertIsNone(next_pending(self.a, [BOB]))

    def test_delete_before_create_does_not_resurrect(self):
        record_id = self.add_mail(self.a)
        put = next_pending(self.a, [BOB])
        with patch("db_operations.get_db_connection", return_value=self.a):
            self.assertTrue(db_operations.delete_mail(record_id, BOB, [], None))
        delete = self.a.execute(
            "SELECT peer,event_id,payload,next_part FROM sync_outbox WHERE event_id != ?", (put[1],)
        ).fetchone()
        self.deliver(delete)
        self.deliver(put)
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 0)
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM sync_tombstones").fetchone()[0], 1)

    def test_partial_frames_and_outbox_survive_reopen(self):
        self.add_mail(self.a, content="A" * 200)
        item = next_pending(self.a, [BOB])
        frames = data_frames(item[1], item[2].encode(), SECRET, ALICE, BOB)
        first = parse_frame(frames[0], SECRET, ALICE, BOB)
        self.assertFalse(receive_part(self.b, ALICE, first))
        clone = sqlite3.connect(":memory:")
        self.addCleanup(clone.close)
        self.b.backup(clone)
        for frame in frames[1:]:
            done = receive_part(clone, ALICE, parse_frame(frame, SECRET, ALICE, BOB))
        self.assertTrue(done)
        self.assertEqual(clone.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 1)
        self.assertIsNotNone(next_pending(self.a, [BOB]))

    def test_admin_sql_delete_is_journaled(self):
        with patch("db_operations.get_db_connection", return_value=self.a):
            db_operations.add_bulletin("General", "Alice", "News", "Hello", [], None)
        self.a.execute("DELETE FROM bulletins")
        self.a.commit()
        payloads = [row[0] for row in self.a.execute("SELECT payload FROM sync_outbox ORDER BY rowid")]
        self.assertEqual(len(payloads), 2)
        self.assertIn('"action":"delete"', payloads[1])

    def test_oversize_record_is_rejected_atomically(self):
        self.add_mail(self.a, content="")
        baseline = next_pending(self.a, [BOB])[2]
        content = "x" * (MAX_MESSAGE_BYTES - len(baseline.encode("utf-8")))
        self.add_mail(self.a, content=content)
        payload = self.a.execute("SELECT payload FROM sync_outbox ORDER BY rowid DESC").fetchone()[0]
        self.assertEqual(len(payload.encode("utf-8")), MAX_MESSAGE_BYTES)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "size limit"):
            self.add_mail(self.a, content=content + "x")
        self.assertEqual(self.a.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 2)
        self.assertEqual(self.a.execute("SELECT COUNT(*) FROM sync_outbox").fetchone()[0], 2)

    def test_outbox_progress_survives_database_reopen(self):
        import tempfile
        from pathlib import Path

        self.add_mail(self.a, content="A" * 200)
        item = next_pending(self.a, [BOB])
        mark_part_sent(self.a, BOB, item[1], 0, 3, now=100)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bbs.db"
            copy = sqlite3.connect(path)
            self.a.backup(copy)
            copy.close()
            reopened = sqlite3.connect(path)
            self.assertEqual(next_pending(reopened, [BOB], now=101)[3], 1)
            reopened.close()

    def test_conflicting_record_is_not_acknowledged(self):
        self.add_mail(self.a)
        item = next_pending(self.a, [BOB])
        self.deliver(item)
        altered = item[2].replace('"subject":"Hi"', '"subject":"Changed"')
        conflicting = (BOB, "ff" * 16, altered, 0)
        with self.assertRaisesRegex(SyncError, "Conflicting"):
            self.deliver(conflicting)
        self.assertEqual(self.b.execute("SELECT subject FROM mail").fetchone()[0], "Hi")
        self.assertEqual(self.b.execute("SELECT receiving FROM sync_guard").fetchone()[0], 0)

    def test_completed_event_id_cannot_be_reused_with_different_content(self):
        self.add_mail(self.a)
        item = next_pending(self.a, [BOB])
        self.deliver(item)
        payload = item[2].replace('"kind":"mail"', '"kind":"fail"')
        modified = (item[0], item[1], payload, item[3])
        with self.assertRaisesRegex(SyncError, "Conflicting completed event"):
            self.deliver(modified)
