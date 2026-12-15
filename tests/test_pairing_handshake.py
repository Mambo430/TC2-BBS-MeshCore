import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pairing_handshake import (
    AckFrame, HandshakeError, IncomingMessage, OutgoingMessage, PairingSession,
    ack_frame, data_frame, parse_frame,
)
from sync_protocol import MAX_FRAME_BYTES


REQUEST_ID = "0123456789abcdef" * 2


def _identity():
    key = Ed25519PrivateKey.generate()
    return key, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _deliver(request_id, kind, payload, receiver):
    """Send one message frame by frame, requiring each frame to be acknowledged before the next."""
    sender = OutgoingMessage(request_id, kind, payload)
    completed = None
    while not sender.done:
        text = sender.current()
        assert len(text) <= MAX_FRAME_BYTES
        ack_text, result = receiver.accept(parse_frame(text))
        assert sender.acknowledge(parse_frame(ack_text))
        completed = result or completed
    return completed


def _run_exchange(initiator, responder, initiator_key, responder_key):
    message_1 = _deliver(REQUEST_ID, "1", initiator.initiator_first_message(), IncomingMessage(REQUEST_ID, "1"))
    message_2 = _deliver(REQUEST_ID, "2", responder.responder_handle_first(message_1), IncomingMessage(REQUEST_ID, "2"))
    message_3 = _deliver(REQUEST_ID, "3", initiator.initiator_handle_second(message_2), IncomingMessage(REQUEST_ID, "3"))
    responder.responder_handle_third(message_3)
    initiator_ciphertext = initiator.seal_confirmation(initiator_key.sign(initiator.confirmation_input()))
    responder.open_confirmation(_deliver(REQUEST_ID, "I", initiator_ciphertext, IncomingMessage(REQUEST_ID, "I")))
    responder_ciphertext = responder.seal_confirmation(responder_key.sign(responder.confirmation_input()))
    initiator.open_confirmation(_deliver(REQUEST_ID, "R", responder_ciphertext, IncomingMessage(REQUEST_ID, "R")))


class PairingHandshakeTests(unittest.TestCase):
    def setUp(self):
        self.initiator_key, self.initiator_public = _identity()
        self.responder_key, self.responder_public = _identity()

    def _sessions(self):
        initiator = PairingSession(True, REQUEST_ID, self.initiator_public, self.responder_public)
        responder = PairingSession(False, REQUEST_ID, self.responder_public, self.initiator_public)
        return initiator, responder

    def test_chunked_exchange_confirms_both_identities_and_yields_matching_secret(self):
        initiator, responder = self._sessions()
        _run_exchange(initiator, responder, self.initiator_key, self.responder_key)
        secret = initiator.sync_secret()
        self.assertEqual(len(secret), 32)
        self.assertEqual(secret, responder.sync_secret())

        other_initiator, other_responder = self._sessions()
        _run_exchange(other_initiator, other_responder, self.initiator_key, self.responder_key)
        self.assertNotEqual(secret, other_initiator.sync_secret())

    def test_confirmation_signed_by_unpinned_key_is_rejected(self):
        impostor_key, _ = _identity()
        initiator, responder = self._sessions()
        message_1 = initiator.initiator_first_message()
        message_2 = responder.responder_handle_first(message_1)
        message_3 = initiator.initiator_handle_second(message_2)
        responder.responder_handle_third(message_3)
        ciphertext = initiator.seal_confirmation(impostor_key.sign(initiator.confirmation_input()))
        with self.assertRaises(HandshakeError):
            responder.open_confirmation(ciphertext)
        with self.assertRaises(HandshakeError):
            responder.sync_secret()

    def test_tampered_handshake_message_is_rejected(self):
        initiator, responder = self._sessions()
        message_1 = initiator.initiator_first_message()
        message_2 = bytearray(responder.responder_handle_first(message_1))
        message_2[-1] ^= 0x01
        with self.assertRaises(HandshakeError):
            initiator.initiator_handle_second(bytes(message_2))

    def test_duplicates_are_reacknowledged_and_gaps_or_conflicts_are_rejected(self):
        frames = [parse_frame(data_frame(REQUEST_ID, "2", index, 3, bytes([index]) * 54)) for index in range(3)]
        inbox = IncomingMessage(REQUEST_ID, "2")
        with self.assertRaises(HandshakeError):
            inbox.accept(frames[1])
        inbox.accept(frames[0])
        ack, result = inbox.accept(frames[0])
        self.assertEqual(ack, ack_frame(REQUEST_ID, "2", 0))
        self.assertIsNone(result)
        with self.assertRaises(HandshakeError):
            inbox.accept(parse_frame(data_frame(REQUEST_ID, "2", 0, 3, b"x" * 54)))
        inbox.accept(frames[1])
        _, result = inbox.accept(frames[2])
        self.assertEqual(result, bytes([0]) * 54 + bytes([1]) * 54 + bytes([2]) * 54)

    def test_stale_or_mismatched_acknowledgements_do_not_advance(self):
        outgoing = OutgoingMessage(REQUEST_ID, "1", b"\x01" * 60)
        first = outgoing.current()
        self.assertFalse(outgoing.acknowledge(AckFrame(REQUEST_ID, "1", 1)))
        self.assertFalse(outgoing.acknowledge(AckFrame(REQUEST_ID, "2", 0)))
        self.assertEqual(outgoing.current(), first)
        self.assertTrue(outgoing.acknowledge(parse_frame(ack_frame(REQUEST_ID, "1", 0))))
        self.assertEqual(parse_frame(outgoing.current()).index, 1)
        self.assertFalse(outgoing.done)

    def test_non_canonical_or_malformed_frames_are_rejected(self):
        valid = data_frame(REQUEST_ID, "1", 0, 1, b"\x01")
        self.assertEqual(parse_frame(valid).data, b"\x01")
        # "AR==" decodes to the same byte as "AQ==" but has nonzero padding bits, so it is not canonical.
        non_canonical = valid[:-4] + "AR=="
        for text in (non_canonical, valid.replace("|1|00|01|", "|1|01|01|"), valid + "|"):
            with self.assertRaises(HandshakeError):
                parse_frame(text)


if __name__ == "__main__":
    unittest.main()
