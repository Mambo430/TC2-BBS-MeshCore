import asyncio
import logging
import sqlite3
import time
from collections import OrderedDict
from meshcore import EventType, MeshCore
from meshcore.events import Event

from identities import matching_contacts, normalize_contact_prefix, normalize_public_key
from db_operations import get_db_connection
from message_processing import process_message
from sync_protocol import PREFIX, AckFrame, ProtocolError, ack_frame, data_frames, parse_frame
from sync_store import SyncError, acknowledge, defer_pending, mark_part_sent, next_pending, receive_part
from utils import get_user_state, send_message, update_user_state


logger = logging.getLogger(__name__)
CONNECTION_REPLY = "TC2-BBS MeshCore connection OK."
MAX_DM_BYTES = 120
RECEIVED_CACHE_SECONDS = 300
RECEIVED_CACHE_SIZE = 4096
SYNC_ACK_INTERVAL = 30
SYNC_POLL_SECONDS = 1


def split_message(text):
    chunks = []
    chunk = ""
    size = 0
    for character in text:
        width = len(character.encode("utf-8"))
        if size + width > MAX_DM_BYTES:
            chunks.append(chunk)
            chunk = ""
            size = 0
        chunk += character
        size += width
    if chunk:
        chunks.append(chunk)
    return chunks


class BBSInterface:
    def __init__(self, contacts, allowed_nodes, announcement_channel):
        self.contacts = {}
        for contact in contacts.values():
            try:
                key = normalize_public_key(contact.get("public_key"))
            except ValueError:
                logger.warning("Ignoring contact with invalid public key")
                continue
            self.contacts[key] = contact
        self.allowed_nodes = allowed_nodes
        self.bbs_nodes = []
        self.announcement_channel = announcement_channel
        self.outbox = []

    def queue_message(self, destination, message):
        self.outbox.append(("direct", destination, message))

    def announce_urgent(self):
        if self.announcement_channel is not None:
            self.outbox.append((
                "channel", self.announcement_channel,
                "New urgent bulletin. Send CB,,Urgent to view.",
            ))


class MeshCoreError(Exception):
    pass


class MeshCoreTransport:
    def __init__(self, port, allowed_nodes=(), announcement_channel=None, sync_peers=None):
        self.port = port
        self.allowed_nodes = allowed_nodes
        self.announcement_channel = announcement_channel
        self.sync_peers = sync_peers or {}
        self.local_public_key = None
        self.sent_second = None
        self.sent_this_second = set()
        self.received = OrderedDict()
        self.sync_acks = OrderedDict()

    def received_before(self, sender, payload):
        timestamp = payload.get("sender_timestamp")
        if not isinstance(timestamp, int):
            return False
        now = time.monotonic()
        while self.received and next(iter(self.received.values())) <= now - RECEIVED_CACHE_SECONDS:
            self.received.popitem(last=False)
        key = (sender, timestamp, payload["txt_type"], payload["text"])
        if key in self.received:
            return True
        self.received[key] = now
        if len(self.received) > RECEIVED_CACHE_SIZE:
            self.received.popitem(last=False)
        return False

    async def message_timestamp(self, destination, message):
        # Identical messages in the same second produce the same packet hash.
        while True:
            now = time.time()
            second = int(now)
            if second != self.sent_second:
                self.sent_second = second
                self.sent_this_second.clear()
            key = (destination, message)
            if key not in self.sent_this_second:
                self.sent_this_second.add(key)
                return second
            await asyncio.sleep(max(0.01, second + 1 - now))

    async def run(self):
        delay = 1
        while True:
            radio = None
            try:
                logger.info("Connecting to MeshCore companion on %s", self.port)
                radio = await MeshCore.create_serial(self.port, auto_reconnect=False)
                if radio is None:
                    raise ConnectionError("Companion did not respond")
                logger.info("MeshCore companion connected")
                delay = 1
                await self.run_session(radio)
            except (ConnectionError, OSError, MeshCoreError) as error:
                logger.warning("MeshCore connection unavailable: %s", error)
            finally:
                if radio is not None:
                    await radio.disconnect()
            logger.info("Retrying in %s seconds", delay)
            await asyncio.sleep(delay)
            delay = min(delay * 2, 30)

    async def run_session(self, radio):
        events = asyncio.Queue()
        subscriptions = [
            radio.subscribe(event_type, events.put_nowait)
            for event_type in (
                EventType.CONTACT_MSG_RECV,
                EventType.MESSAGES_WAITING,
                EventType.DISCONNECTED,
            )
        ]
        try:
            if self.sync_peers:
                try:
                    self.local_public_key = normalize_public_key(radio.self_info.get("public_key"))
                except (AttributeError, ValueError) as error:
                    raise MeshCoreError("Companion did not report a valid public key") from error
                if self.local_public_key in self.sync_peers:
                    raise MeshCoreError("The companion cannot be its own sync peer")
            contacts = await self.get_contacts(radio)
            logger.info("Loaded %s contacts; listening for direct messages", len(contacts))
            events.put_nowait(Event(EventType.MESSAGES_WAITING, {}))
            while True:
                try:
                    event = await asyncio.wait_for(events.get(), timeout=SYNC_POLL_SECONDS) if self.sync_peers else await events.get()
                except asyncio.TimeoutError:
                    event = None
                if event is not None and event.type == EventType.DISCONNECTED:
                    raise ConnectionError(event.payload.get("reason", "disconnected"))
                if event is not None and event.type == EventType.MESSAGES_WAITING:
                    await self.fetch_messages(radio)
                elif event is not None and event.type == EventType.CONTACT_MSG_RECV:
                    contacts = await self.handle_message(radio, contacts, event)
                if self.sync_peers:
                    contacts = await self.send_pending(radio, contacts)
        finally:
            for subscription in subscriptions:
                subscription.unsubscribe()

    async def get_contacts(self, radio):
        result = await radio.commands.get_contacts()
        if result.type != EventType.CONTACTS:
            raise MeshCoreError(f"Unable to load contacts: {result.payload}")
        return result.payload

    async def fetch_messages(self, radio):
        while True:
            result = await radio.commands.get_msg(timeout=5)
            if result.type == EventType.NO_MORE_MSGS:
                return
            if result.type == EventType.ERROR:
                raise MeshCoreError(f"Unable to fetch messages: {result.payload}")

    async def send_pending(self, radio, contacts):
        conn = get_db_connection()
        item = next_pending(conn, list(self.sync_peers))
        if item is None:
            return contacts
        peer, event_id, payload, part = item
        contacts, contact = await self.resolve_contact(radio, contacts, peer)
        if contact is None:
            logger.error("Cannot sync: peer contact is unknown or ambiguous")
            defer_pending(conn, peer, event_id)
            return contacts
        try:
            frames = data_frames(event_id, payload.encode("utf-8"), self.sync_peers[peer], self.local_public_key, peer)
            if not 0 <= part < len(frames):
                raise SyncError("Invalid pending part index")
            timestamp = await self.message_timestamp(peer, frames[part])
            result = await radio.commands.send_msg_with_retry(contact, frames[part], timestamp=timestamp)
            if result is None or result.type != EventType.MSG_SENT:
                logger.warning("Sync frame delivery was not acknowledged by the companion peer")
                defer_pending(conn, peer, event_id)
            else:
                mark_part_sent(conn, peer, event_id, part, len(frames))
        except (ProtocolError, SyncError) as error:
            logger.error("Unable to send queued sync event: %s", error)
            defer_pending(conn, peer, event_id)
        return contacts

    async def resolve_contact(self, radio, contacts, peer):
        matches = matching_contacts(contacts, peer[:12])
        if len(matches) != 1 or normalize_public_key(matches[0]["public_key"]) != peer:
            contacts = await self.get_contacts(radio)
            matches = matching_contacts(contacts, peer[:12])
        if len(matches) == 1 and normalize_public_key(matches[0]["public_key"]) == peer:
            return contacts, matches[0]
        return contacts, None

    async def receive_sync(self, radio, contact, sender_id, text):
        secret = self.sync_peers.get(sender_id)
        if secret is None or self.local_public_key is None:
            logger.warning("Ignoring sync frame from an unconfigured peer")
            return
        conn = get_db_connection()
        try:
            frame = parse_frame(text, secret, sender_id, self.local_public_key)
            if isinstance(frame, AckFrame):
                acknowledge(conn, sender_id, frame.event_id)
                return
            if not receive_part(conn, sender_id, frame):
                return
            now = time.monotonic()
            while self.sync_acks and next(iter(self.sync_acks.values())) <= now - SYNC_ACK_INTERVAL:
                self.sync_acks.popitem(last=False)
            ack_key = (sender_id, frame.event_id)
            if ack_key in self.sync_acks:
                return
            reply = ack_frame(frame.event_id, secret, self.local_public_key, sender_id)
            timestamp = await self.message_timestamp(sender_id, reply)
            result = await radio.commands.send_msg_with_retry(contact, reply, timestamp=timestamp)
            if result is None or result.type != EventType.MSG_SENT:
                logger.warning("Sync application acknowledgment was not delivered")
            else:
                self.sync_acks[ack_key] = time.monotonic()
                if len(self.sync_acks) > RECEIVED_CACHE_SIZE:
                    self.sync_acks.popitem(last=False)
        except (ProtocolError, SyncError, sqlite3.Error) as error:
            logger.warning("Rejected sync frame: %s", error)

    async def handle_message(self, radio, contacts, event):
        payload = event.payload
        prefix = payload.get("pubkey_prefix", "")
        text = payload.get("text", "")
        if not isinstance(text, str) or payload.get("txt_type") not in (0, 2):
            logger.warning("Ignoring unsupported direct message")
            return contacts
        try:
            prefix = normalize_contact_prefix(prefix)
        except ValueError:
            logger.warning("Ignoring direct message with invalid contact prefix")
            return contacts
        contacts = await self.get_contacts(radio)
        matches = matching_contacts(contacts, prefix)
        if len(matches) != 1:
            logger.warning("Ignoring message: contact prefix is unknown or ambiguous")
            return contacts

        sender_id = normalize_public_key(matches[0]["public_key"])
        if text.startswith(PREFIX):
            await self.receive_sync(radio, matches[0], sender_id, text)
            return contacts
        if self.received_before(sender_id, payload):
            logger.info("Ignoring repeated direct message from %s", sender_id[:12])
            return contacts
        interface = BBSInterface(contacts, self.allowed_nodes, self.announcement_channel)
        state = get_user_state(sender_id)
        if text.strip().lower() == "ping" and (not state or state['command'] in ('MAIN_MENU', 'MENU')):
            send_message(CONNECTION_REPLY, sender_id, interface)
        else:
            try:
                process_message(sender_id, text, interface)
            except sqlite3.IntegrityError as error:
                logger.error("Unable to save BBS record: %s", error)
                update_user_state(sender_id, None)
                send_message("Unable to save the record. Check its size and try again.", sender_id, interface)

        for kind, destination, message in interface.outbox:
            if kind == "channel":
                result = await radio.commands.send_chan_msg(destination, message)
                if result.type != EventType.OK:
                    logger.error("Urgent announcement failed: %s", result.payload)
                continue
            recipients = matching_contacts(contacts, destination[:12])
            if len(recipients) != 1 or normalize_public_key(recipients[0]["public_key"]) != destination:
                logger.error("Cannot send direct message: recipient is unknown or ambiguous")
                continue
            for chunk in split_message(message):
                timestamp = await self.message_timestamp(destination, chunk)
                result = await radio.commands.send_msg_with_retry(recipients[0], chunk, timestamp=timestamp)
                if result is None:
                    logger.error("MeshCore reply delivery was not acknowledged after retries")
                    break
                if result.type != EventType.MSG_SENT:
                    logger.error("MeshCore reply failed: %s", result.payload)
                    break
                logger.info("MeshCore reply acknowledged for %s", destination[:12])
        return contacts
