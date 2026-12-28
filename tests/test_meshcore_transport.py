import asyncio
import configparser
import hashlib
import sqlite3
import unittest
from unittest.mock import AsyncMock, patch

from meshcore import EventType
from meshcore.events import Event

import command_handlers
import db_operations
from discovery_protocol import DISCOVERY_CHANNEL, pairing_request_frame
from meshcore_transport import (
    CONNECTION_REPLY, MAX_DM_BYTES, PUBLIC_REPLY, MeshCoreError, MeshCoreTransport,
    ensure_companion_auto_add, ensure_discovery_channel, is_bbs_query, split_message,
)
from utils import user_states


ALICE = "aabbccddeeff" + "11" * 26
BOB = "112233445566" + "22" * 26
SELF = "33" * 32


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
        self.self_info = {"public_key": SELF, "manual_add_contacts": False}
        self.get_autoadd_config = AsyncMock(return_value=Event(EventType.AUTOADD_CONFIG, {"config": 3}))
        self.set_autoadd_config = AsyncMock(return_value=Event(EventType.OK, {}))
        self.get_contacts_count = 0
        self.device_query_reply = Event(EventType.DEVICE_INFO, {})
        self.disconnect = AsyncMock()

    async def send_device_query(self):
        if self.device_query_reply is None:
            await asyncio.sleep(3600)
        return self.device_query_reply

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


class ChannelRadio:
    def __init__(self, names):
        self.commands = self
        self.slots = [
            {"channel_idx": index, "channel_name": name, "channel_secret": secret}
            for index, (name, secret) in enumerate(names)
        ]
        self.set_channel = AsyncMock(side_effect=self.create_channel)

    async def send_device_query(self):
        return Event(EventType.DEVICE_INFO, {"max_channels": len(self.slots)})

    async def get_channel(self, index):
        return Event(EventType.CHANNEL_INFO, self.slots[index].copy())

    async def create_channel(self, index, name):
        self.slots[index] = {
            "channel_idx": index, "channel_name": name,
            "channel_secret": hashlib.sha256(name.encode("utf-8")).digest()[:16],
        }
        return Event(EventType.OK, {})


class CompanionAutoAddTests(unittest.IsolatedAsyncioTestCase):
    def make_radio(self, config=1, manual=True):
        radio = FakeRadio({})
        radio.self_info["manual_add_contacts"] = manual
        radio.get_autoadd_config = AsyncMock(side_effect=[
            Event(EventType.AUTOADD_CONFIG, {"config": config, "max_hops": 4}),
            Event(EventType.AUTOADD_CONFIG, {"config": config | 1 | (2 if manual else 0), "max_hops": 4}),
        ])
        radio.set_autoadd_config = AsyncMock(return_value=Event(EventType.OK, {}))
        return radio

    async def test_enables_missing_settings_without_changing_other_flags_or_hop_limit(self):
        for manual, config, expected in (
            (True, 0x14, 0x17),
            (True, 0x15, 0x17),
            (True, 0x16, 0x17),
            (False, 0x14, 0x15),
            (False, 0x16, 0x17),
        ):
            with self.subTest(manual=manual, config=config):
                radio = self.make_radio(config=config, manual=manual)
                await ensure_companion_auto_add(radio)
                radio.set_autoadd_config.assert_awaited_once_with(expected)
                self.assertEqual(radio.get_autoadd_config.await_count, 2)

    async def test_does_not_write_if_both_settings_are_already_enabled(self):
        for manual, config in ((True, 3), (False, 1)):
            with self.subTest(manual=manual):
                radio = self.make_radio(config=config, manual=manual)
                await ensure_companion_auto_add(radio)
                radio.get_autoadd_config.assert_awaited_once()
                radio.set_autoadd_config.assert_not_awaited()

    async def test_reports_failed_read_write_or_verification(self):
        for stage in ("read", "write", "verify"):
            with self.subTest(stage=stage):
                radio = self.make_radio()
                if stage == "read":
                    radio.get_autoadd_config.side_effect = [Event(EventType.ERROR, {})]
                elif stage == "write":
                    radio.set_autoadd_config.return_value = Event(EventType.ERROR, {})
                else:
                    radio.get_autoadd_config.side_effect = [
                        Event(EventType.AUTOADD_CONFIG, {"config": 1}),
                        Event(EventType.AUTOADD_CONFIG, {"config": 1}),
                    ]
                with self.assertRaises(MeshCoreError):
                    await ensure_companion_auto_add(radio)


class DiscoveryChannelTests(unittest.IsolatedAsyncioTestCase):
    async def test_creates_in_first_free_slot_and_reuses_it(self):
        radio = ChannelRadio([("Public", b"p" * 16), ("", bytes(16)), ("", bytes(16))])
        self.assertEqual(await ensure_discovery_channel(radio), 1)
        self.assertEqual(await ensure_discovery_channel(radio), 1)
        radio.set_channel.assert_awaited_once_with(1, "#bbs-sync")
        self.assertEqual(radio.slots[0]["channel_name"], "Public")

    async def test_rejects_conflict_or_full_slots_without_overwriting(self):
        correct = hashlib.sha256(DISCOVERY_CHANNEL.encode("utf-8")).digest()[:16]
        for slots, reason in (
            ([("#bbs-sync", b"x" * 16), ("", bytes(16))], "different key"),
            ([("#bbs-sync", correct), ("#bbs-sync", correct)], "Multiple"),
            ([("Public", b"p" * 16)], "No free"),
        ):
            with self.subTest(reason=reason):
                radio = ChannelRadio(slots)
                with self.assertRaisesRegex(MeshCoreError, reason):
                    await ensure_discovery_channel(radio)
                radio.set_channel.assert_not_awaited()

    async def test_failed_or_unverifiable_creation_is_reported(self):
        radio = ChannelRadio([("", bytes(16))])
        radio.set_channel.side_effect = None
        radio.set_channel.return_value = Event(EventType.ERROR, {})
        with self.assertRaisesRegex(MeshCoreError, "create"):
            await ensure_discovery_channel(radio)
        radio.set_channel.return_value = Event(EventType.OK, {})
        with self.assertRaisesRegex(MeshCoreError, "verify"):
            await ensure_discovery_channel(radio)

    async def test_failed_channel_read_does_not_modify_slots(self):
        radio = ChannelRadio([("", bytes(16)), ("Public", b"p" * 16)])
        radio.get_channel = AsyncMock(side_effect=[
            Event(EventType.CHANNEL_INFO, radio.slots[0]),
            Event(EventType.ERROR, {}),
        ])
        with self.assertRaisesRegex(MeshCoreError, "read"):
            await ensure_discovery_channel(radio)
        radio.set_channel.assert_not_awaited()


class PublicResponderTests(unittest.IsolatedAsyncioTestCase):
    def make_radio(self):
        radio = FakeRadio({})
        radio.send_advert = AsyncMock(return_value=Event(EventType.OK, {}))
        return radio

    def channel_event(self, text, channel_idx=0):
        return Event(EventType.CHANNEL_MSG_RECV, {"channel_idx": channel_idx, "text": text, "txt_type": 0})

    def test_matches_bbs_query_ignoring_case_and_sender_name(self):
        for text in ("BBS?", "bbs?", "  Bbs?  ", "Alice: BBS?", "Alice: bbs?"):
            with self.subTest(text=text):
                self.assertTrue(is_bbs_query(text))
        for text in ("BBS", "BBS? please", "Alice: hi", "a: b: BBS?", "BBS?!"):
            with self.subTest(text=text):
                self.assertFalse(is_bbs_query(text))

    async def test_advert_and_reply_are_sent_once_per_cooldown(self):
        transport = MeshCoreTransport("/dev/fake", public_channel=0, public_cooldown_seconds=3600)
        transport.public_channel_ready = True
        radio = self.make_radio()
        with patch("meshcore_transport.time.monotonic", side_effect=[1000.0, 1100.0, 5000.0]):
            await transport.handle_channel_message(radio, self.channel_event("Alice: BBS?"))
            await transport.handle_channel_message(radio, self.channel_event("BBS?"))
            await transport.handle_channel_message(radio, self.channel_event("BBS?"))
        radio.send_advert.assert_awaited_with(flood=True)
        self.assertEqual(radio.send_advert.await_count, 2)
        self.assertEqual(radio.channel_sent, [(0, PUBLIC_REPLY)] * 2)

    async def test_other_channel_or_unverified_channel_gets_no_reply(self):
        radio = self.make_radio()
        transport = MeshCoreTransport("/dev/fake", public_channel=0)
        transport.public_channel_ready = True
        await transport.handle_channel_message(radio, self.channel_event("BBS?", channel_idx=1))
        transport.public_channel_ready = False
        await transport.handle_channel_message(radio, self.channel_event("BBS?"))
        disabled = MeshCoreTransport("/dev/fake")
        await disabled.handle_channel_message(radio, self.channel_event("BBS?"))
        self.assertEqual(radio.channel_sent, [])
        radio.send_advert.assert_not_awaited()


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

    async def test_auto_add_runs_on_each_session_and_can_be_disabled(self):
        radio = FakeRadio({})
        with patch("meshcore_transport.ensure_companion_auto_add", new_callable=AsyncMock) as ensure:
            await self.start_session(radio)
            await self.wait_until(lambda: ensure.await_count == 1)
            await self.start_session(FakeRadio({}))
            await self.wait_until(lambda: ensure.await_count == 2)
            task = asyncio.create_task(MeshCoreTransport("/dev/fake", auto_add_companions=False).run_session(
                FakeRadio({})))
            self.addAsyncCleanup(self.stop_session, task)
            await asyncio.sleep(0.01)
            self.assertEqual(ensure.await_count, 2)

    async def test_auto_add_failure_is_logged_and_session_continues(self):
        radio = FakeRadio({ALICE: contact(ALICE)}, [direct(ALICE)])
        with patch("meshcore_transport.ensure_companion_auto_add", new=AsyncMock(side_effect=MeshCoreError("test"))):
            with self.assertLogs("meshcore_transport", level="ERROR") as logs:
                await self.start_session(radio)
                await self.wait_until(lambda: radio.sent)
        self.assertIn("auto-add setup failed", "\n".join(logs.output))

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

    async def test_unresponsive_companion_ends_session_for_reconnect(self):
        radio = FakeRadio({})
        radio.device_query_reply = None
        with patch("meshcore_transport.HEARTBEAT_SECONDS", 0.01), \
                patch("meshcore_transport.HEARTBEAT_TIMEOUT_SECONDS", 0.01):
            _, task = await self.start_session(radio)
            with self.assertRaises(ConnectionError):
                await asyncio.wait_for(task, 1)

    async def test_responsive_companion_keeps_session_running(self):
        radio = FakeRadio({})
        with patch("meshcore_transport.HEARTBEAT_SECONDS", 0.01):
            _, task = await self.start_session(radio)
            await asyncio.sleep(0.1)
            self.assertFalse(task.done())
            await self.stop_session(task)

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

    async def test_tcp_interface_connects_to_configured_companion(self):
        radio = FakeRadio({})
        transport = MeshCoreTransport(None, tcp_host="10.0.30.170", tcp_port=5000)
        with patch("meshcore_transport.MeshCore.create_tcp", new=AsyncMock(return_value=radio)) as tcp, \
                patch("meshcore_transport.MeshCore.create_serial", new=AsyncMock()) as serial:
            self.assertIs(await transport.connect_radio(), radio)
        tcp.assert_awaited_once_with("10.0.30.170", 5000, auto_reconnect=False)
        serial.assert_not_awaited()

    async def test_discovery_setup_is_gated_and_failure_does_not_stop_bbs(self):
        radio = FakeRadio({ALICE: contact(ALICE)}, [direct(ALICE)])
        with patch("meshcore_transport.ensure_discovery_channel", new_callable=AsyncMock) as ensure:
            await self.start_session(radio)
            await self.wait_until(lambda: radio.sent)
            ensure.assert_not_awaited()

        radio = FakeRadio({ALICE: contact(ALICE)}, [direct(ALICE)])
        transport = MeshCoreTransport("/dev/fake", discovery_enabled=True)
        with patch("meshcore_transport.ensure_discovery_channel", new=AsyncMock(side_effect=MeshCoreError("test"))):
            with self.assertLogs("meshcore_transport", level="ERROR") as logs:
                task = asyncio.create_task(transport.run_session(radio))
                self.addAsyncCleanup(self.stop_session, task)
                await self.wait_until(lambda: radio.sent)
            self.assertIn("BBS remains available", "\n".join(logs.output))
        self.assertEqual(radio.sent[0], (ALICE, CONNECTION_REPLY))

    async def test_discovery_channel_is_checked_again_after_reconnect(self):
        first = FakeRadio({})
        second = FakeRadio({BOB: contact(BOB)}, [direct(BOB)])
        transport = MeshCoreTransport("/dev/fake", discovery_enabled=True)
        with (
            patch("meshcore_transport.MeshCore.create_serial", new=AsyncMock(side_effect=[first, second])),
            patch("meshcore_transport.ensure_discovery_channel", new=AsyncMock(return_value=3)) as ensure,
        ):
            task = asyncio.create_task(transport.run())
            try:
                await self.wait_until(lambda: EventType.DISCONNECTED in first.subscriptions)
                first.emit(Event(EventType.DISCONNECTED, {"reason": "serial_disconnect"}))
                await asyncio.wait_for(self.wait_for_reply(second), 3)
                self.assertEqual(ensure.await_count, 2)
                self.assertEqual(transport.discovery_channel, 3)
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task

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

    async def test_administrator_approves_pinned_pairing_request_and_peer_learns_it(self):
        request = "2" * 32
        radio = FakeRadio({ALICE: contact(ALICE, "Alice"), BOB: contact(BOB, "Bob")})
        transport = MeshCoreTransport("/dev/fake", discovery_enabled=True,
                                      admin_keys=[ALICE], pairing_peers=[BOB])
        await transport.receive_pairing(radio, contact(BOB, "Bob"), BOB, pairing_request_frame(request))
        await transport.handle_message(radio, radio.contacts, direct(BOB, f"pa {request[:8]}"))
        self.assertEqual(self.connection.execute("SELECT state FROM pairing_requests").fetchone()[0], "pending")
        await transport.handle_message(radio, radio.contacts, direct(ALICE, "pr"))
        self.assertTrue(any(key == ALICE and request[:8] in msg for key, msg in radio.sent))
        await transport.handle_message(radio, radio.contacts, direct(ALICE, f"pa {request[:8]}"))
        await transport.receive_pairing(radio, contact(BOB, "Bob"), BOB, pairing_request_frame(request))
        self.assertEqual(radio.sent[-1], (BOB, f"~BH1|S|{request}|A"))

    async def test_listed_key_is_auto_accepted_and_other_pinned_keys_still_need_approval(self):
        radio = FakeRadio({ALICE: contact(ALICE, "Alice"), BOB: contact(BOB, "Bob")})
        transport = MeshCoreTransport("/dev/fake", discovery_enabled=True, admin_keys=[ALICE],
                                      pairing_peers=[BOB, ALICE], auto_accept_keys=[BOB])
        await transport.receive_pairing(radio, contact(BOB, "Bob"), BOB, pairing_request_frame("4" * 32))
        self.assertEqual(radio.sent[-1], (BOB, f"~BH1|S|{'4' * 32}|A"))
        await transport.receive_pairing(radio, contact(ALICE, "Alice"), ALICE, pairing_request_frame("5" * 32))
        self.assertEqual(radio.sent[-1], (ALICE, f"~BH1|S|{'5' * 32}|P"))
        states = dict(self.connection.execute("SELECT request_id, state FROM pairing_requests").fetchall())
        self.assertEqual(states, {"4" * 32: "accepted", "5" * 32: "pending"})

    async def test_unpinned_peers_cannot_pair_and_only_pinned_keys_can_be_initiated(self):
        radio = FakeRadio({ALICE: contact(ALICE, "Alice"), BOB: contact(BOB, "Bob")})
        transport = MeshCoreTransport("/dev/fake", discovery_enabled=True,
                                      admin_keys=[ALICE], pairing_peers=[BOB])
        await transport.receive_pairing(radio, contact(ALICE, "Alice"), ALICE, pairing_request_frame("3" * 32))
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM pairing_requests").fetchone()[0], 0)
        await transport.handle_message(radio, radio.contacts, direct(ALICE, f"pi {ALICE[:8]}"))
        self.assertTrue(any("No unique pinned peer" in msg for key, msg in radio.sent if key == ALICE))
        await transport.handle_message(radio, radio.contacts, direct(ALICE, f"pi {BOB[:8]}"))
        self.assertEqual(self.connection.execute(
            "SELECT peer, direction FROM pairing_requests"
        ).fetchall(), [(BOB, "outgoing")])

    async def test_pinned_peer_plain_text_gets_no_menu_reply(self):
        radio = FakeRadio({ALICE: contact(ALICE, "Alice"), BOB: contact(BOB, "Bob")})
        transport = MeshCoreTransport("/dev/fake", discovery_enabled=True,
                                      admin_keys=[ALICE], pairing_peers=[BOB])
        await transport.handle_message(radio, radio.contacts, direct(BOB, "Pairing request sent"))
        self.assertEqual(radio.sent, [])
        self.assertEqual(db_operations.get_mail(BOB), [])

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

