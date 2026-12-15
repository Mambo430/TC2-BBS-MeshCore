import asyncio
import configparser
import sqlite3
import unittest
from unittest.mock import AsyncMock, patch

from meshcore import EventType
from meshcore.events import Event

import command_handlers
import db_operations
from meshcore_transport import (
    CONNECTION_REPLY, MAX_DM_BYTES, MeshCoreError, MeshCoreTransport, split_message,
)
from utils import user_states


ALICE = "aabbccddeeff" + "11" * 26
BOB = "112233445566" + "22" * 26


class FakeSubscription:
    def __init__(self, subscriptions, event_type, callback):
        self.subscriptions = subscriptions
        self.event_type = event_type
        self.callback = callback

    def unsubscribe(self):
        self.subscriptions[self.event_type].remove(self.callback)


class FakeRadio:
    def __init__(self, contacts, messages=()):
        self.contacts = contacts
        self.messages = list(messages)
        self.subscriptions = {}
        self.sent = []
        self.channel_sent = []
        self.commands = self
        self.get_contacts_count = 0
        self.disconnect = AsyncMock()

    def subscribe(self, event_type, callback):
        self.subscriptions.setdefault(event_type, []).append(callback)
        return FakeSubscription(self.subscriptions, event_type, callback)

    def emit(self, event):
        for callback in list(self.subscriptions.get(event.type, [])):
            callback(event)

    async def get_contacts(self):
        self.get_contacts_count += 1
        return Event(EventType.CONTACTS, self.contacts)

    async def get_msg(self, timeout=None):
        if not self.messages:
            return Event(EventType.NO_MORE_MSGS, {})
        event = self.messages.pop(0)
        self.emit(event)
        return event

    async def send_msg_with_retry(self, contact, message, timestamp=None):
        self.sent.append((contact["public_key"], message))
        return Event(EventType.MSG_SENT, {})

    async def send_chan_msg(self, channel, message):
        self.channel_sent.append((channel, message))
        return Event(EventType.OK, {})


def contact(key, name="Test"):
    return {"public_key": key, "adv_name": name}


def direct(key, text="ping"):
    return Event(EventType.CONTACT_MSG_RECV, {
        "pubkey_prefix": key[:12], "text": text, "txt_type": 0,
    })


class TransportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        user_states.clear()
        self.connection = sqlite3.connect(":memory:")
        self.db_patch = patch("db_operations.get_db_connection", return_value=self.connection)
        self.db_patch.start()
        self.transport_db_patch = patch("meshcore_transport.get_db_connection", return_value=self.connection)
        self.transport_db_patch.start()
        db_operations.initialize_database()
        config = configparser.ConfigParser()
        config.read_dict({"menu": {
            "main_menu_items": "Q, B, U, X",
            "bbs_menu_items": "M, B, C, X",
            "utilities_menu_items": "F, X",
        }})
        command_handlers.configure_menus(config)

    def tearDown(self):
        self.transport_db_patch.stop()
        self.db_patch.stop()
        self.connection.close()
        user_states.clear()

    async def start_session(self, radio):
        transport = MeshCoreTransport("/dev/fake")
        task = asyncio.create_task(transport.run_session(radio))
        self.addAsyncCleanup(self.stop_session, task)
        return transport, task

    async def stop_session(self, task):
        if task.done():
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def wait_until(self, predicate):
        async def wait():
            while not predicate():
                await asyncio.sleep(0)
        await asyncio.wait_for(wait(), 1)

    async def test_drains_queued_direct_messages_and_replies_to_each_contact(self):
        radio = FakeRadio(
            {ALICE: contact(ALICE), BOB: contact(BOB)},
            [direct(ALICE), direct(BOB)],
        )
        await self.start_session(radio)
        await self.wait_until(lambda: len(radio.sent) == 2)
        self.assertEqual(radio.sent, [(ALICE, CONNECTION_REPLY), (BOB, CONNECTION_REPLY)])

    async def test_notification_fetches_new_messages(self):
        radio = FakeRadio({ALICE: contact(ALICE)})
        await self.start_session(radio)
        await self.wait_until(lambda: EventType.MESSAGES_WAITING in radio.subscriptions)
        radio.messages.append(direct(ALICE))
        radio.emit(Event(EventType.MESSAGES_WAITING, {}))
        await self.wait_until(lambda: radio.sent)
        self.assertEqual(radio.sent[0][0], ALICE)

    async def test_ambiguous_and_unknown_prefix_do_not_send(self):
        collision = ALICE[:12] + "33" * 26
        radio = FakeRadio(
            {ALICE: contact(ALICE), collision: contact(collision), BOB: contact(BOB)},
            [direct(ALICE), direct("ffeeddccbbaa" + "44" * 26)],
        )
        await self.start_session(radio)
        await self.wait_until(lambda: not radio.messages)
        await asyncio.sleep(0.01)
        self.assertEqual(radio.sent, [])

    async def test_disconnect_ends_session_and_unsubscribes(self):
        radio = FakeRadio({})
        _, task = await self.start_session(radio)
        await self.wait_until(lambda: EventType.DISCONNECTED in radio.subscriptions)
        radio.emit(Event(EventType.DISCONNECTED, {"reason": "serial_disconnect"}))
        with self.assertRaises(ConnectionError):
            await task
        self.assertTrue(all(not callbacks for callbacks in radio.subscriptions.values()))

    async def test_send_error_is_reported(self):
        radio = FakeRadio({ALICE: contact(ALICE)}, [direct(ALICE)])
        radio.send_msg_with_retry = AsyncMock(return_value=Event(EventType.ERROR, {"reason": "failed"}))
        with self.assertLogs("meshcore_transport", level="ERROR") as logs:
            await self.start_session(radio)
            await self.wait_until(lambda: radio.send_msg_with_retry.await_count)
            await asyncio.sleep(0)
        self.assertIn("failed", "\n".join(logs.output))

    async def test_unacknowledged_reply_is_reported(self):
        radio = FakeRadio({ALICE: contact(ALICE)}, [direct(ALICE)])
        radio.send_msg_with_retry = AsyncMock(return_value=None)
        with self.assertLogs("meshcore_transport", level="ERROR") as logs:
            await self.start_session(radio)
            await self.wait_until(lambda: radio.send_msg_with_retry.await_count)
            await asyncio.sleep(0)
        self.assertIn("not acknowledged", "\n".join(logs.output))

    async def test_fetch_error_ends_session(self):
        radio = FakeRadio({})
        radio.get_msg = AsyncMock(return_value=Event(EventType.ERROR, {"reason": "timeout"}))
        with self.assertRaisesRegex(MeshCoreError, "timeout"):
            await MeshCoreTransport("/dev/fake").run_session(radio)
        self.assertTrue(all(not callbacks for callbacks in radio.subscriptions.values()))

    async def test_unknown_contact_refreshes_contacts_before_replying(self):
        radio = FakeRadio({})
        await self.start_session(radio)
        await self.wait_until(lambda: radio.get_contacts_count == 1)
        radio.contacts = {ALICE: contact(ALICE)}
        radio.messages.append(direct(ALICE))
        radio.emit(Event(EventType.MESSAGES_WAITING, {}))
        await self.wait_until(lambda: radio.sent)
        self.assertEqual(radio.get_contacts_count, 2)
        self.assertEqual(radio.sent[0][0], ALICE)

    async def test_contact_collision_added_after_start_is_rejected(self):
        radio = FakeRadio({ALICE: contact(ALICE)})
        await self.start_session(radio)
        await self.wait_until(lambda: radio.get_contacts_count == 1)
        collision = ALICE[:12] + "33" * 26
        radio.contacts = {ALICE: contact(ALICE), collision: contact(collision)}
        radio.messages.append(direct(ALICE))
        radio.emit(Event(EventType.MESSAGES_WAITING, {}))
        await self.wait_until(lambda: radio.get_contacts_count == 2)
        await asyncio.sleep(0)
        self.assertEqual(radio.sent, [])

    async def test_reconnect_reloads_contacts_and_fetches_queued_messages(self):
        first = FakeRadio({})
        second = FakeRadio({BOB: contact(BOB)}, [direct(BOB)])
        transport = MeshCoreTransport("/dev/fake")
        with patch(
            "meshcore_transport.MeshCore.create_serial",
            new=AsyncMock(side_effect=[first, second]),
        ) as connect:
            task = asyncio.create_task(transport.run())
            try:
                await self.wait_until(lambda: EventType.DISCONNECTED in first.subscriptions)
                first.emit(Event(EventType.DISCONNECTED, {"reason": "serial_disconnect"}))
                await asyncio.wait_for(self.wait_for_reply(second), 3)
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertEqual(connect.await_count, 2)
            first.disconnect.assert_awaited_once()
            second.disconnect.assert_awaited_once()
            self.assertEqual(second.sent[0][0], BOB)

    async def wait_for_reply(self, radio):
        while not radio.sent:
            await asyncio.sleep(0.01)

    async def test_menu_mail_is_private_and_quick_read_delete_works(self):
        radio = FakeRadio({ALICE: contact(ALICE, "Alice"), BOB: contact(BOB, "Bob")})
        transport = MeshCoreTransport("/dev/fake")
        for text in ("help", "b", "m", "s", "Bob", "b", "hello", "ping", "end"):
            await transport.handle_message(radio, radio.contacts, direct(ALICE, text))
        self.assertEqual(len(db_operations.get_mail(BOB)), 1)
        self.assertEqual(db_operations.get_mail(ALICE), [])
        mail = db_operations.get_mail(BOB)[0]
        self.assertIn("ping", db_operations.get_mail_content(mail[0], BOB)[3])
        self.assertTrue(any(key == BOB and "new mail" in msg for key, msg in radio.sent))
        for text in ("CM", "1", "d"):
            await transport.handle_message(radio, radio.contacts, direct(BOB, text))
        self.assertEqual(db_operations.get_mail(BOB), [])
        self.assertTrue(any(key == BOB and "hello" in msg for key, msg in radio.sent))

    async def test_bulletins_allow_list_and_optional_channel(self):
        radio = FakeRadio({ALICE: contact(ALICE, "Alice"), BOB: contact(BOB, "Bob")})
        transport = MeshCoreTransport("/dev/fake", [ALICE], 3)
        await transport.handle_message(radio, radio.contacts, direct(BOB, "PB,, urgent ,,no,,no"))
        self.assertEqual(db_operations.get_bulletins("urgent"), [])
        for text in ("help", "b", "b", "u", "p", "subject", "content", "end"):
            await transport.handle_message(radio, radio.contacts, direct(ALICE, text))
        self.assertEqual(len(db_operations.get_bulletins("urgent")), 1)
        self.assertEqual(len(radio.channel_sent), 1)
        self.assertEqual(radio.channel_sent[0][0], 3)
        self.assertNotIn("content", radio.channel_sent[0][1])
        await transport.handle_message(radio, radio.contacts, direct(BOB, "CB,,Urgent"))
        await transport.handle_message(radio, radio.contacts, direct(BOB, "1"))
        self.assertTrue(any(key == BOB and "content" in msg for key, msg in radio.sent))

    async def test_channel_directory_quick_commands(self):
        radio = FakeRadio({ALICE: contact(ALICE, "Alice")})
        transport = MeshCoreTransport("/dev/fake")
        for text in ("CHP,,Local,,key", "CHL", "1"):
            await transport.handle_message(radio, radio.contacts, direct(ALICE, text))
        self.assertEqual(db_operations.get_channels(), [("Local", "key")])
        self.assertTrue(any("Channel URL: key" in msg for _, msg in radio.sent))

    async def test_bare_quick_command_reports_usage(self):
        radio = FakeRadio({ALICE: contact(ALICE)})
        transport = MeshCoreTransport("/dev/fake")
        for text in ("PB", "CB", "SM", "CHP"):
            await transport.handle_message(radio, radio.contacts, direct(ALICE, text))
        self.assertEqual(len(radio.sent), 4)
        self.assertTrue(all("format:" in msg for _, msg in radio.sent))

    async def test_menu_urgent_post_denied_and_announcements_disabled_by_default(self):
        radio = FakeRadio({ALICE: contact(ALICE, "Alice"), BOB: contact(BOB, "Bob")})
        transport = MeshCoreTransport("/dev/fake", [ALICE])
        for text in ("help", "b", "b", "u", "p"):
            await transport.handle_message(radio, radio.contacts, direct(BOB, text))
        self.assertTrue(any("permission" in msg for key, msg in radio.sent if key == BOB))
        await transport.handle_message(radio, radio.contacts, direct(ALICE, "PB,,Urgent,,News,,Hi"))
        self.assertEqual(len(db_operations.get_bulletins("urgent")), 1)
        self.assertEqual(radio.channel_sent, [])

    async def test_channel_send_error_is_logged(self):
        radio = FakeRadio({ALICE: contact(ALICE)})
        radio.send_chan_msg = AsyncMock(return_value=Event(EventType.ERROR, {"reason": "bad channel"}))
        transport = MeshCoreTransport("/dev/fake", (), 2)
        with self.assertLogs("meshcore_transport", level="ERROR") as logs:
            await transport.handle_message(radio, radio.contacts, direct(ALICE, "PB,,Urgent,,News,,Hi"))
        self.assertIn("bad channel", "\n".join(logs.output))

    async def test_failed_chunk_stops_remaining_chunks(self):
        radio = FakeRadio({ALICE: contact(ALICE)})
        radio.send_msg_with_retry = AsyncMock(return_value=None)
        transport = MeshCoreTransport("/dev/fake")
        with patch("meshcore_transport.process_message") as process:
            process.side_effect = lambda sender, text, interface: interface.queue_message(sender, "x" * 300)
            with self.assertLogs("meshcore_transport", level="ERROR"):
                await transport.handle_message(radio, radio.contacts, direct(ALICE, "hello"))
        self.assertEqual(radio.send_msg_with_retry.await_count, 1)

    async def test_identical_chunks_do_not_reuse_packet_timestamp(self):
        radio = FakeRadio({ALICE: contact(ALICE)})
        radio.send_msg_with_retry = AsyncMock(return_value=Event(EventType.MSG_SENT, {}))
        transport = MeshCoreTransport("/dev/fake")
        with patch("meshcore_transport.process_message") as process:
            process.side_effect = lambda sender, text, interface: interface.queue_message(sender, "x" * 240)
            await transport.handle_message(radio, radio.contacts, direct(ALICE, "hello"))
        first, second = radio.send_msg_with_retry.await_args_list
        self.assertNotEqual(first.kwargs["timestamp"], second.kwargs["timestamp"])

    async def test_retried_incoming_message_does_not_duplicate_mail(self):
        radio = FakeRadio({ALICE: contact(ALICE, "Alice"), BOB: contact(BOB, "Bob")})
        transport = MeshCoreTransport("/dev/fake")
        event = direct(ALICE, "SM,,Bob,,Subject,,Hello")
        event.payload["sender_timestamp"] = 12345
        await transport.handle_message(radio, radio.contacts, event)
        await transport.handle_message(radio, radio.contacts, event)
        self.assertEqual(len(db_operations.get_mail(BOB)), 1)

    def test_splitting_preserves_unicode_and_byte_limit(self):
        text = "a" * 119 + "😀" + "é" * 100 + "end"
        chunks = split_message(text)
        self.assertEqual("".join(chunks), text)
        self.assertTrue(all(len(chunk.encode("utf-8")) <= MAX_DM_BYTES for chunk in chunks))
        self.assertEqual(len(split_message("a" * MAX_DM_BYTES)), 1)
        self.assertEqual(len(split_message("a" * (MAX_DM_BYTES + 1))), 2)

