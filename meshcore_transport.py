import asyncio
import functools
import hashlib
import logging
import sqlite3
import time
from collections import OrderedDict
from meshcore import EventType, MeshCore
from meshcore.events import Event

from handshake_driver import HandshakeDriver
from identities import matching_contacts, normalize_contact_prefix, normalize_public_key
from db_operations import get_db_connection
from discovery_protocol import (
    DISCOVERY_CHANNEL, PAIRING_PREFIX, DiscoveryProtocolError, PairingRequest, PairingStatus,
    PairingResponse, pairing_request_frame, pairing_response_frame, parse_pairing_frame,
)
from message_processing import process_message
from pairing_admin import admin_command_reply
from pairing_handshake import PREFIX as HANDSHAKE_PREFIX
from pairing_store import (
    POLL_SECONDS, RETRY_SECONDS, PairingError, decide_incoming_request, next_outgoing_request, receive_request,
    receive_status, record_outgoing_send,
)
from sync_protocol import PREFIX, AckFrame, ProtocolError, ack_frame, data_frames, parse_frame
from sync_store import (
    SyncError, acknowledge, defer_pending, load_handshake_secrets, mark_part_sent, next_pending, receive_part,
)
from utils import get_user_state, send_message, update_user_state


logger = logging.getLogger(__name__)
CONNECTION_REPLY = "TC2-BBS MeshCore connection OK."
PUBLIC_CHANNEL_NAME = "Public"
PUBLIC_REPLY = 'BBS-MeshCore is online. Send a Flood Advert and DM to this node with "help" for command menu.'
AUTO_ADD_OVERWRITE_OLDEST = 0x01
AUTO_ADD_CHAT = 0x02
MAX_DM_BYTES = 120
RECEIVED_CACHE_SECONDS = 300
RECEIVED_CACHE_SIZE = 4096
SYNC_ACK_INTERVAL = 30
SYNC_POLL_SECONDS = 1
# A silent TCP link may stay open after the companion restarts, so the session
# probes the companion after this much silence and reconnects if it doesn't answer.
HEARTBEAT_SECONDS = 60
HEARTBEAT_TIMEOUT_SECONDS = 10


def is_bbs_query(text):
    """Return True for a channel message whose body is "BBS?", ignoring case and the "Name: " prefix."""
    body = text.split(": ", 1)[1] if ": " in text else text
    return body.strip().casefold() == "bbs?"


async def public_channel_is_public(radio, index):
    result = await radio.commands.get_channel(index)
    if result is None or result.type != EventType.CHANNEL_INFO:
        logger.error("Unable to read companion channel %s for the BBS? responder", index)
        return False
    if result.payload.get("channel_name") != PUBLIC_CHANNEL_NAME:
        logger.error("Companion channel %s is not %r; the BBS? responder stays off", index, PUBLIC_CHANNEL_NAME)
        return False
    return True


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


async def ensure_companion_auto_add(radio):
    manual = radio.self_info.get("manual_add_contacts")
    if not isinstance(manual, bool):
        raise MeshCoreError("Companion did not report its contact-add mode")
    result = await radio.commands.get_autoadd_config()
    if result is None or result.type != EventType.AUTOADD_CONFIG:
        raise MeshCoreError("Unable to read companion auto-add settings")
    config = result.payload.get("config")
    if type(config) is not int or not 0 <= config <= 255:
        raise MeshCoreError("Companion returned invalid auto-add settings")
    required = AUTO_ADD_OVERWRITE_OLDEST | (AUTO_ADD_CHAT if manual else 0)
    expected = config | required
    if config == expected:
        return
    result = await radio.commands.set_autoadd_config(expected)
    if result is None or result.type != EventType.OK:
        raise MeshCoreError("Unable to enable companion auto-add and overwrite")
    result = await radio.commands.get_autoadd_config()
    if (result is None or result.type != EventType.AUTOADD_CONFIG
            or result.payload.get("config") != expected):
        raise MeshCoreError("Unable to verify companion auto-add settings")


async def ensure_discovery_channel(radio):
    info = await radio.commands.send_device_query()
    if info is None or info.type != EventType.DEVICE_INFO:
        raise MeshCoreError("Unable to query companion channel capacity")
    capacity = info.payload.get("max_channels")
    if type(capacity) is not int or not 1 <= capacity <= 256:
        raise MeshCoreError("Companion did not report a valid channel capacity")
    expected_key = hashlib.sha256(DISCOVERY_CHANNEL.encode("utf-8")).digest()[:16]
    matches = []
    empty = None
    for index in range(capacity):
        result = await radio.commands.get_channel(index)
        if result is None or result.type != EventType.CHANNEL_INFO:
            raise MeshCoreError(f"Unable to read companion channel {index}")
        channel = result.payload
        if (channel.get("channel_idx") != index
                or not isinstance(channel.get("channel_name"), str)
                or not isinstance(channel.get("channel_secret"), bytes)
                or len(channel["channel_secret"]) != 16):
            raise MeshCoreError(f"Invalid companion channel information at slot {index}")
        if channel["channel_name"] == DISCOVERY_CHANNEL:
            if channel["channel_secret"] != expected_key:
                raise MeshCoreError("#bbs-sync exists with a different key")
            matches.append(index)
        elif channel["channel_name"] == "" and empty is None:
            empty = index
    if len(matches) > 1:
        raise MeshCoreError("Multiple #bbs-sync channels found")
    if matches:
        return matches[0]
    if empty is None:
        raise MeshCoreError("No free companion channel slot for #bbs-sync")
    result = await radio.commands.set_channel(empty, DISCOVERY_CHANNEL)
    if result is None or result.type != EventType.OK:
        raise MeshCoreError("Unable to create #bbs-sync channel")
    result = await radio.commands.get_channel(empty)
    if (result is None or result.type != EventType.CHANNEL_INFO
            or result.payload.get("channel_idx") != empty
            or result.payload.get("channel_name") != DISCOVERY_CHANNEL
            or result.payload.get("channel_secret") != expected_key):
        raise MeshCoreError("Unable to verify the created #bbs-sync channel")
    return empty


class MeshCoreTransport:
    def __init__(self, port, allowed_nodes=(), announcement_channel=None, sync_peers=None, discovery_enabled=False,
                 admin_keys=(), pairing_peers=(), auto_accept_keys=(), retry_seconds=RETRY_SECONDS,
                 poll_seconds=POLL_SECONDS, public_channel=None, public_cooldown_seconds=3600,
                 public_flood_advert=True, tcp_host=None, tcp_port=None, auto_add_companions=True):
        self.port = port
        self.tcp_host = tcp_host
        self.tcp_port = tcp_port
        self.auto_add_companions = auto_add_companions
        self.public_channel = public_channel
        self.public_cooldown_seconds = public_cooldown_seconds
        self.public_flood_advert = public_flood_advert
        self.public_channel_ready = False
        self.public_last_reply = None
        self.allowed_nodes = allowed_nodes
        self.announcement_channel = announcement_channel
        self.sync_peers = sync_peers or {}
        self.discovery_enabled = discovery_enabled
        self.admin_keys = frozenset(admin_keys)
        self.pairing_peers = tuple(pairing_peers)
        self.auto_accept_keys = frozenset(auto_accept_keys)
        self.retry_seconds = retry_seconds
        self.poll_seconds = poll_seconds
        self.discovery_channel = None
        self.local_public_key = None
        self.handshakes = None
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

    async def connect_radio(self):
        if self.tcp_host is not None:
            return await MeshCore.create_tcp(self.tcp_host, self.tcp_port, auto_reconnect=False)
        return await MeshCore.create_serial(self.port, auto_reconnect=False)

    async def run(self):
        delay = 1
        endpoint = f"{self.tcp_host}:{self.tcp_port}" if self.tcp_host is not None else self.port
        while True:
            radio = None
            try:
                logger.info("Connecting to MeshCore companion on %s", endpoint)
                radio = await self.connect_radio()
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
                EventType.CHANNEL_MSG_RECV,
                EventType.MESSAGES_WAITING,
                EventType.DISCONNECTED,
            )
        ]
        try:
            if self.auto_add_companions:
                try:
                    await ensure_companion_auto_add(radio)
                    logger.info("Companion auto-add and overwrite-oldest are enabled")
                except MeshCoreError as error:
                    logger.error("Companion auto-add setup failed: %s; BBS remains available", error)
            self.discovery_channel = None
            if self.discovery_enabled:
                try:
                    self.discovery_channel = await ensure_discovery_channel(radio)
                    logger.info("Discovery channel #bbs-sync is available at index %s", self.discovery_channel)
                except MeshCoreError as error:
                    logger.error("Discovery channel setup failed: %s; BBS remains available", error)
            self.public_channel_ready = False
            if self.public_channel is not None:
                self.public_channel_ready = await public_channel_is_public(radio, self.public_channel)
                if self.public_channel_ready:
                    logger.info("BBS? responder is listening on the Public channel at index %s", self.public_channel)
            if self.sync_secrets() or self.discovery_enabled:
                try:
                    self.local_public_key = normalize_public_key(radio.self_info.get("public_key"))
                except (AttributeError, ValueError) as error:
                    raise MeshCoreError("Companion did not report a valid public key") from error
            if self.local_public_key in self.sync_peers:
                raise MeshCoreError("The companion cannot be its own sync peer")
            self.handshakes = None
            if self.discovery_enabled:
                self.handshakes = HandshakeDriver(
                    get_db_connection(), self.local_public_key, self.pairing_peers,
                    send=functools.partial(self.send_handshake, radio),
                    sign=functools.partial(self.sign_handshake, radio),
                )
            contacts = await self.get_contacts(radio)
            logger.info("Loaded %s contacts; listening for direct messages", len(contacts))
            events.put_nowait(Event(EventType.MESSAGES_WAITING, {}))
            last_seen = time.monotonic()
            while True:
                secrets = self.sync_secrets()
                polling = bool(secrets or self.discovery_enabled)
                try:
                    event = await asyncio.wait_for(
                        events.get(), timeout=SYNC_POLL_SECONDS if polling else HEARTBEAT_SECONDS)
                except asyncio.TimeoutError:
                    event = None
                if event is not None:
                    last_seen = time.monotonic()
                elif not polling or time.monotonic() - last_seen >= HEARTBEAT_SECONDS:
                    await self.check_companion(radio)
                    last_seen = time.monotonic()
                if event is not None and event.type == EventType.DISCONNECTED:
                    raise ConnectionError(event.payload.get("reason", "disconnected"))
                if event is not None and event.type == EventType.MESSAGES_WAITING:
                    await self.fetch_messages(radio)
                elif event is not None and event.type == EventType.CONTACT_MSG_RECV:
                    contacts = await self.handle_message(radio, contacts, event)
                elif event is not None and event.type == EventType.CHANNEL_MSG_RECV:
                    await self.handle_channel_message(radio, event)
                if secrets:
                    contacts = await self.send_pending(radio, contacts, secrets)
                if self.discovery_enabled:
                    contacts = await self.send_pairing(radio, contacts)
                    await self.handshakes.tick()
        finally:
            for subscription in subscriptions:
                subscription.unsubscribe()

    async def check_companion(self, radio):
        try:
            result = await asyncio.wait_for(radio.commands.send_device_query(), timeout=HEARTBEAT_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            result = None
        if result is None or result.type == EventType.ERROR:
            raise ConnectionError("companion did not answer liveness check")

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

    def sync_secrets(self):
        """Secrets for every sync peer: manual peers from configuration and handshake-derived peers from the database."""
        return {**self.sync_peers, **load_handshake_secrets(get_db_connection())}

    async def send_pending(self, radio, contacts, secrets):
        conn = get_db_connection()
        item = next_pending(conn, list(secrets))
        if item is None:
            return contacts
        peer, event_id, payload, part = item
        contacts, contact = await self.resolve_contact(radio, contacts, peer)
        if contact is None:
            logger.error("Cannot sync: peer contact is unknown or ambiguous")
            defer_pending(conn, peer, event_id)
            return contacts
        try:
            frames = data_frames(event_id, payload.encode("utf-8"), secrets[peer], self.local_public_key, peer)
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

    async def send_pairing(self, radio, contacts):
        conn = get_db_connection()
        item = next_outgoing_request(conn)
        if item is None:
            return contacts
        peer, request_id, _ = item
        contacts, contact = await self.resolve_contact(radio, contacts, peer)
        if contact is None:
            logger.error("Cannot send pairing request: peer contact is unknown or ambiguous")
        else:
            frame = pairing_request_frame(request_id)
            timestamp = await self.message_timestamp(peer, frame)
            result = await radio.commands.send_msg_with_retry(contact, frame, timestamp=timestamp)
            if result is None or result.type != EventType.MSG_SENT:
                logger.warning("Pairing request was not acknowledged by the companion")
        # Every attempt is counted so that an unreachable peer expires instead of retrying forever.
        record_outgoing_send(conn, request_id, retry_seconds=self.retry_seconds, poll_seconds=self.poll_seconds)
        return contacts

    async def receive_pairing(self, radio, contact, sender_id, text):
        if not self.discovery_enabled:
            logger.info("Ignoring pairing frame: discovery is disabled")
            return
        if sender_id not in self.pairing_peers:
            logger.info("Ignoring pairing frame from a peer that is not pinned: %s", sender_id[:12])
            return
        conn = get_db_connection()
        try:
            frame = parse_pairing_frame(text)
            if isinstance(frame, PairingRequest):
                status = receive_request(conn, sender_id, frame.request_id)
                if (status == PairingStatus.PENDING and sender_id in self.auto_accept_keys
                        and decide_incoming_request(conn, frame.request_id, accept=True)):
                    logger.info("Auto-accepted pairing request from a listed key: %s", sender_id[:12])
                    status = PairingStatus.ACCEPTED
                reply = pairing_response_frame(frame.request_id, status)
                timestamp = await self.message_timestamp(sender_id, reply)
                result = await radio.commands.send_msg_with_retry(contact, reply, timestamp=timestamp)
                if result is None or result.type != EventType.MSG_SENT:
                    logger.warning("Pairing response was not acknowledged by the companion")
            elif isinstance(frame, PairingResponse):
                if not receive_status(conn, sender_id, frame.request_id, frame.status, poll_seconds=self.poll_seconds):
                    logger.info("Ignoring pairing status for an unknown or closed request")
        except (DiscoveryProtocolError, PairingError, sqlite3.Error) as error:
            logger.warning("Rejected pairing frame: %s", error)

    async def send_handshake(self, radio, peer, text):
        contacts = await self.get_contacts(radio)
        _, contact = await self.resolve_contact(radio, contacts, peer)
        if contact is None:
            logger.error("Cannot send pairing handshake: peer contact is unknown or ambiguous")
            return False
        timestamp = await self.message_timestamp(peer, text)
        result = await radio.commands.send_msg_with_retry(contact, text, timestamp=timestamp)
        if result is None or result.type != EventType.MSG_SENT:
            logger.warning("Pairing handshake frame was not acknowledged by the companion")
            return False
        return True

    async def sign_handshake(self, radio, data):
        result = await radio.commands.sign(data)
        if result is None or result.type != EventType.SIGNATURE:
            return None
        return result.payload.get("signature")

    async def receive_handshake(self, sender_id, text):
        if not self.discovery_enabled or self.handshakes is None:
            logger.info("Ignoring pairing handshake frame: discovery is disabled")
            return
        if sender_id not in self.pairing_peers:
            logger.info("Ignoring pairing handshake from a peer that is not pinned: %s", sender_id[:12])
            return
        await self.handshakes.receive(sender_id, text)

    async def receive_sync(self, radio, contact, sender_id, text):
        secret = self.sync_secrets().get(sender_id)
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

    async def handle_channel_message(self, radio, event):
        """Answer "BBS?" on the Public channel with an advert and a short reply, at most once per cooldown."""
        if not self.public_channel_ready or event.payload.get("channel_idx") != self.public_channel:
            return
        text = event.payload.get("text")
        if not isinstance(text, str) or not is_bbs_query(text):
            return
        now = time.monotonic()
        if self.public_last_reply is not None and now - self.public_last_reply < self.public_cooldown_seconds:
            logger.info("Ignoring BBS? query during the reply cooldown")
            return
        self.public_last_reply = now
        if self.public_flood_advert:
            result = await radio.commands.send_advert(flood=True)
            if result is None or result.type != EventType.OK:
                logger.error("Flood advert for the BBS? reply failed")
        result = await radio.commands.send_chan_msg(self.public_channel, PUBLIC_REPLY)
        if result is None or result.type != EventType.OK:
            logger.error("BBS? reply was not sent to the Public channel")
        else:
            logger.info("Answered BBS? on the Public channel")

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
        if text.startswith(PAIRING_PREFIX):
            await self.receive_pairing(radio, matches[0], sender_id, text)
            return contacts
        if text.startswith(HANDSHAKE_PREFIX):
            await self.receive_handshake(sender_id, text)
            return contacts
        if self.received_before(sender_id, payload):
            logger.info("Ignoring repeated direct message from %s", sender_id[:12])
            return contacts
        if self.discovery_enabled and sender_id in self.admin_keys:
            reply = admin_command_reply(get_db_connection(), text, self.pairing_peers)
            if reply is not None:
                for chunk in split_message(reply):
                    timestamp = await self.message_timestamp(sender_id, chunk)
                    result = await radio.commands.send_msg_with_retry(matches[0], chunk, timestamp=timestamp)
                    if result is None or result.type != EventType.MSG_SENT:
                        logger.warning("Administrator reply was not acknowledged by the companion")
                        break
                return contacts
        if sender_id in self.pairing_peers:
            # Pinned BBS peers exchange protocol frames only. Their plain-text replies, such as
            # admin command output, must not reach the menu, or two BBS nodes answer each other forever.
            logger.info("Ignoring plain-text message from pinned BBS peer %s", sender_id[:12])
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
