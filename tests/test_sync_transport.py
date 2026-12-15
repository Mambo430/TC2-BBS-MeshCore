import asyncio
import contextvars
import sqlite3
import unittest
from unittest.mock import patch

from meshcore import EventType
from meshcore.events import Event

import db_operations
from meshcore_transport import MeshCoreTransport
from sync_protocol import PREFIX, ack_frame
from sync_store import configure_peers, next_pending
from utils import get_user_state, update_user_state, user_states


ALICE = "ab" * 32
BOB = "cd" * 32
SECRET = bytes(range(32))


class Radio:
    def __init__(self, contact_key):
        self.contacts = {contact_key: {"public_key": contact_key, "adv_name": "Peer"}}
        self.commands = self
        self.sent = []
        self.acknowledge_radio = True

    async def get_contacts(self):
        return Event(EventType.CONTACTS, self.contacts)

    async def send_msg_with_retry(self, contact, message, timestamp=None):
        self.sent.append(message)
        return Event(EventType.MSG_SENT, {}) if self.acknowledge_radio else None


class Subscription:
    def __init__(self, callbacks, event_type, callback):
        self.callbacks = callbacks
        self.event_type = event_type
        self.callback = callback

    def unsubscribe(self):
        self.callbacks[self.event_type].remove(self.callback)


class LinkedRadio(Radio):
    def __init__(self, own_key, contact_key):
        super().__init__(contact_key)
        self.self_info = {"public_key": own_key}
        self.own_key = own_key
        self.callbacks = {}
        self.messages = []
        self.other = None

    def subscribe(self, event_type, callback):
        self.callbacks.setdefault(event_type, []).append(callback)
        return Subscription(self.callbacks, event_type, callback)

    def emit(self, event):
        for callback in list(self.callbacks.get(event.type, [])):
            callback(event)

    async def get_msg(self, timeout=None):
        if not self.messages:
            return Event(EventType.NO_MORE_MSGS, {})
        event = self.messages.pop(0)
        self.emit(event)
        return event

    async def send_msg_with_retry(self, contact, message, timestamp=None):
        self.other.messages.append(incoming(self.own_key, message))
        self.other.emit(Event(EventType.MESSAGES_WAITING, {}))
        return Event(EventType.MSG_SENT, {})


def incoming(sender, text):
    return Event(EventType.CONTACT_MSG_RECV, {
        "pubkey_prefix": sender[:12], "txt_type": 0, "text": text,
    })


class SyncTransportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.a = sqlite3.connect(":memory:")
        self.b = sqlite3.connect(":memory:")
        for conn in (self.a, self.b):
            with patch("db_operations.get_db_connection", return_value=conn):
                db_operations.initialize_database()
        configure_peers(self.a, [BOB])
        configure_peers(self.b, [ALICE])
        self.ta = MeshCoreTransport("/dev/a", sync_peers={BOB: SECRET})
        self.tb = MeshCoreTransport("/dev/b", sync_peers={ALICE: SECRET})
        self.ta.local_public_key = ALICE
        self.tb.local_public_key = BOB
        self.ra = Radio(BOB)
        self.rb = Radio(ALICE)

    def tearDown(self):
        self.a.close()
        self.b.close()
        user_states.clear()

    async def send_all(self):
        with patch("meshcore_transport.get_db_connection", return_value=self.a):
            while next_pending(self.a, [BOB]) is not None:
                await self.ta.send_pending(self.ra, self.ra.contacts, self.ta.sync_secrets())
        self.assertTrue(self.ra.sent)

    async def deliver(self, transport, radio, conn, sender, frame):
        with patch("meshcore_transport.get_db_connection", return_value=conn):
            await transport.handle_message(radio, radio.contacts, incoming(sender, frame))

    async def test_lost_reordered_and_retried_frames_eventually_acknowledge(self):
        with patch("db_operations.get_db_connection", return_value=self.a):
            db_operations.add_mail(ALICE, "Alice", BOB, "Subject", "Hello 😀" * 20, [], None)
        await self.send_all()
        frames = self.ra.sent[:]
        self.assertTrue(all(frame.startswith(PREFIX) and len(frame.encode()) <= 120 for frame in frames))
        for frame in reversed(frames[1:]):
            await self.deliver(self.tb, self.rb, self.b, ALICE, frame)
        await self.deliver(self.tb, self.rb, self.b, ALICE, frames[-1])
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 0)
        self.assertEqual(self.rb.sent, [])

        self.a.execute("UPDATE sync_outbox SET due=0")
        self.a.commit()
        self.ra.sent.clear()
        await self.send_all()
        for frame in self.ra.sent:
            await self.deliver(self.tb, self.rb, self.b, ALICE, frame)
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 1)
        self.assertEqual(len(self.rb.sent), 1)
        self.assertEqual(self.a.execute("SELECT COUNT(*) FROM sync_outbox").fetchone()[0], 1)

        # A dropped application acknowledgment causes a safe retry and re-acknowledgment.
        self.rb.sent.clear()
        self.tb.sync_acks.clear()
        await self.deliver(self.tb, self.rb, self.b, ALICE, frames[0])
        await self.deliver(self.ta, self.ra, self.a, BOB, self.rb.sent[0])
        self.assertEqual(self.a.execute("SELECT COUNT(*) FROM sync_outbox").fetchone()[0], 0)
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 1)

    async def test_invalid_mac_and_unknown_peers_cannot_change_state(self):
        with patch("db_operations.get_db_connection", return_value=self.a):
            db_operations.add_bulletin("General", "Alice", "News", "Hello", [], None)
        await self.send_all()
        frame = self.ra.sent[0]
        altered = frame[:-1] + ("0" if frame[-1] != "0" else "1")
        with self.assertLogs("meshcore_transport", level="WARNING"):
            await self.deliver(self.tb, self.rb, self.b, ALICE, altered)
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM sync_fragments").fetchone()[0], 0)
        self.assertEqual(self.rb.sent, [])
        event_id = self.a.execute("SELECT event_id FROM sync_outbox").fetchone()[0]
        forged_ack = ack_frame(event_id, bytes(reversed(SECRET)), BOB, ALICE)
        with self.assertLogs("meshcore_transport", level="WARNING"):
            await self.deliver(self.ta, self.ra, self.a, BOB, forged_ack)
        self.assertEqual(self.a.execute("SELECT COUNT(*) FROM sync_outbox").fetchone()[0], 1)
        self.tb.sync_peers = {}
        with self.assertLogs("meshcore_transport", level="WARNING"):
            await self.deliver(self.tb, self.rb, self.b, ALICE, frame)
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM bulletins").fetchone()[0], 0)

    async def test_radio_ack_failure_keeps_durable_outbox(self):
        with patch("db_operations.get_db_connection", return_value=self.a):
            db_operations.add_bulletin("General", "Alice", "News", "Hello", [], None)
        self.ra.acknowledge_radio = False
        with patch("meshcore_transport.get_db_connection", return_value=self.a):
            with self.assertLogs("meshcore_transport", level="WARNING"):
                await self.ta.send_pending(self.ra, self.ra.contacts, self.ta.sync_secrets())
        row = self.a.execute("SELECT next_part, due FROM sync_outbox").fetchone()
        self.assertEqual(row[0], 0)
        self.assertGreater(row[1], 0)

    async def test_oversized_composed_mail_fails_without_losing_server(self):
        update_user_state(BOB, {
            "command": "MAIL", "step": 7, "recipient_id": ALICE,
            "subject": "Large", "content": "😀" * 1200,
        })
        with patch("db_operations.get_db_connection", return_value=self.a):
            with self.assertLogs("meshcore_transport", level="ERROR"):
                await self.ta.handle_message(self.ra, self.ra.contacts, incoming(BOB, "END"))
        self.assertEqual(self.a.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 0)
        self.assertIsNone(get_user_state(BOB))
        self.assertTrue(any("Unable to save" in text for text in self.ra.sent))

    async def test_two_running_sessions_exchange_and_acknowledge(self):
        with patch("db_operations.get_db_connection", return_value=self.a):
            db_operations.add_bulletin("General", "Alice", "News", "Hello", [], None)
            db_operations.add_mail(ALICE, "Alice", BOB, "Subject", "Hello", [], None)
        radio_a, radio_b = LinkedRadio(ALICE, BOB), LinkedRadio(BOB, ALICE)
        radio_a.other, radio_b.other = radio_b, radio_a
        current_db = contextvars.ContextVar("current_sync_test_db")

        async def run(transport, radio, conn):
            token = current_db.set(conn)
            try:
                await transport.run_session(radio)
            finally:
                current_db.reset(token)

        with (
            patch("meshcore_transport.get_db_connection", side_effect=current_db.get),
            patch("meshcore_transport.SYNC_POLL_SECONDS", 0.001),
        ):
            tasks = [
                asyncio.create_task(run(self.ta, radio_a, self.a)),
                asyncio.create_task(run(self.tb, radio_b, self.b)),
            ]
            try:
                async def wait_for_sync():
                    while self.a.execute("SELECT COUNT(*) FROM sync_outbox").fetchone()[0]:
                        for task in tasks:
                            if task.done():
                                task.result()
                        await asyncio.sleep(0.01)
                await asyncio.wait_for(wait_for_sync(), 5)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM bulletins").fetchone()[0], 1)
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM mail").fetchone()[0], 1)
        self.assertEqual(self.b.execute("SELECT COUNT(*) FROM sync_outbox").fetchone()[0], 0)
