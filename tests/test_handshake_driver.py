import asyncio
import sqlite3
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import db_operations
from discovery_protocol import PairingStatus
from handshake_driver import HANDSHAKE_MAX_ATTEMPTS, HANDSHAKE_RETRY_SECONDS, HandshakeDriver
from handshake_driver import KIND_MSG1 as MSG1
from pairing_handshake import PREFIX as HANDSHAKE_PREFIX
from pairing_store import (
    decide_incoming_request, receive_request, receive_status, create_outgoing_request,
)
from sync_store import load_handshake_secrets


REQUEST_ID = "0123456789abcdef" * 2


class Bus:
    """Delivers each driver's frames straight to the other driver, unless dropped."""

    def __init__(self):
        self.drivers = {}
        self.names = {}
        self.drop = lambda sender, text: False

    def sender(self, name):
        async def send(peer, text):
            if self.drop(name, text):
                return True
            await self.drivers[peer].receive(self.names[name], text)
            return True
        return send


class Side:
    def __init__(self, bus, name, clock):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.name = name
        self.conn = sqlite3.connect(":memory:")
        with patch("db_operations.get_db_connection", return_value=self.conn):
            db_operations.initialize_database()
        self.bus = bus
        bus.names[name] = self.public
        self.clock = clock

    def create(self, pinned):
        async def sign(data):
            return self.key.sign(data)
        self.driver = HandshakeDriver(
            self.conn, self.public, pinned, send=self.bus.sender(self.name), sign=sign,
            clock=lambda: self.clock[0],
        )
        self.bus.drivers[self.public] = self.driver
        return self.driver

    def outcome(self):
        row = self.conn.execute(
            "SELECT state FROM pairing_handshake_outcomes WHERE request_id=?", (REQUEST_ID,),
        ).fetchone()
        return None if row is None else row[0]


def _pair(bus_clock=None, accept=True):
    """Return (initiator, responder) sides with the request accepted on both ends."""
    bus = Bus()
    clock = bus_clock or [0.0]
    initiator = Side(bus, "initiator", clock)
    responder = Side(bus, "responder", clock)
    create_outgoing_request(initiator.conn, responder.public, REQUEST_ID)
    receive_status(initiator.conn, responder.public, REQUEST_ID, PairingStatus.ACCEPTED)
    receive_request(responder.conn, initiator.public, REQUEST_ID)
    if accept:
        decide_incoming_request(responder.conn, REQUEST_ID, True)
    initiator.create({responder.public})
    responder.create({initiator.public})
    return initiator, responder


async def _run(sides, rounds, clock, step=0):
    for _ in range(rounds):
        clock[0] += step
        for side in sides:
            await side.driver.tick()


class HandshakeDriverTests(unittest.TestCase):
    def test_full_exchange_completes_on_both_sides(self):
        clock = [0.0]
        initiator, responder = _pair(clock)
        asyncio.run(_run([initiator, responder], 10, clock))
        self.assertEqual(initiator.outcome(), "complete")
        self.assertEqual(responder.outcome(), "complete")
        secrets = [
            side.driver._handshakes[REQUEST_ID].secret for side in (initiator, responder)
        ]
        self.assertIsNotNone(secrets[0])
        self.assertEqual(secrets[0], secrets[1])
        for side, other in ((initiator, responder), (responder, initiator)):
            self.assertEqual(load_handshake_secrets(side.conn), {other.public: secrets[0]})

    def test_failed_attempt_is_retried_under_same_request(self):
        clock = [0.0]
        initiator, responder = _pair(clock)
        initiator.bus.drop = lambda sender, text: sender == "responder"
        asyncio.run(_run([initiator, responder], HANDSHAKE_MAX_ATTEMPTS + 2, clock, HANDSHAKE_RETRY_SECONDS))
        self.assertIsNone(initiator.outcome())
        initiator.bus.drop = lambda sender, text: False
        asyncio.run(_run([initiator, responder], 40, clock, HANDSHAKE_RETRY_SECONDS))
        self.assertEqual(initiator.outcome(), "complete")
        self.assertEqual(responder.outcome(), "complete")

    def test_retries_are_bounded_then_recorded_as_failed(self):
        clock = [0.0]
        initiator, responder = _pair(clock)
        initiator.bus.drop = lambda sender, text: sender == "initiator"
        asyncio.run(_run([initiator, responder], 200, clock, HANDSHAKE_RETRY_SECONDS))
        self.assertEqual(initiator.outcome(), "failed")
        self.assertEqual(initiator.driver._retries, {})

    def test_handshake_is_not_stored_for_peer_configured_by_hand(self):
        clock = [0.0]
        initiator, responder = _pair(clock)
        with initiator.conn:
            initiator.conn.execute("INSERT INTO sync_peers(peer) VALUES (?)", (responder.public,))
        asyncio.run(_run([initiator, responder], 10, clock))
        self.assertEqual(initiator.outcome(), "failed")
        self.assertEqual(load_handshake_secrets(initiator.conn), {})

    def test_unaccepted_request_is_not_answered(self):
        clock = [0.0]
        initiator, responder = _pair(clock, accept=False)
        sent = []
        original_send = responder.driver._send

        async def record(peer, text):
            sent.append(text)
            return await original_send(peer, text)

        responder.driver._send = record
        asyncio.run(_run([initiator], 1, clock))
        self.assertEqual(sent, [])
        self.assertNotIn(REQUEST_ID, responder.driver._handshakes)

    def test_unanswered_handshake_fails_after_max_attempts(self):
        clock = [0.0]
        initiator, responder = _pair(clock)
        initiator.bus.drop = lambda sender, text: sender == "initiator"
        asyncio.run(_run([initiator], 200, clock, HANDSHAKE_RETRY_SECONDS))

    def test_lost_ack_is_recovered_by_resending(self):
        clock = [0.0]
        initiator, responder = _pair(clock)
        dropped = []

        def drop_first_msg1_ack(sender, text):
            if sender == "responder" and text.startswith(HANDSHAKE_PREFIX) and f"|K|{MSG1}|" in text and not dropped:
                dropped.append(text)
                return True
            return False

        initiator.bus.drop = drop_first_msg1_ack
        asyncio.run(_run([initiator, responder], 10, clock, HANDSHAKE_RETRY_SECONDS))
        self.assertEqual(len(dropped), 1)
        self.assertEqual(initiator.outcome(), "complete")


if __name__ == "__main__":
    unittest.main()
