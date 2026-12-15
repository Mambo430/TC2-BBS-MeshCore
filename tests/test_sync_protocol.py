import unittest

from sync_protocol import (
    AckFrame, DataFrame, MAX_FRAME_BYTES, MAX_MESSAGE_BYTES, ProtocolError,
    ack_frame, data_frames, parse_frame,
)


ALICE = "ab" * 32
BOB = "cd" * 32
SECRET = bytes(range(32))
EVENT = "0123456789abcdef" * 2


class SyncProtocolTests(unittest.TestCase):
    def test_round_trip_at_payload_limit(self):
        payload = "😀abc".encode() * 585 + b"x"
        self.assertLessEqual(len(payload), MAX_MESSAGE_BYTES)
        frames = data_frames(EVENT, payload, SECRET, ALICE, BOB)
        self.assertTrue(all(len(frame.encode()) <= MAX_FRAME_BYTES for frame in frames))
        parts = [parse_frame(frame, SECRET, ALICE, BOB) for frame in frames]
        self.assertTrue(all(isinstance(part, DataFrame) for part in parts))
        self.assertEqual(b"".join(part.data for part in parts), payload)
        self.assertEqual([part.index for part in parts], list(range(len(parts))))

    def test_rejects_tampering_wrong_peer_and_oversize(self):
        frame = data_frames(EVENT, b"hello", SECRET, ALICE, BOB)[0]
        for invalid, key, sender, receiver in (
            (frame.replace("aGVsbG8=", "aGVsbGE="), SECRET, ALICE, BOB),
            (frame, bytes(reversed(SECRET)), ALICE, BOB),
            (frame, SECRET, BOB, ALICE),
        ):
            with self.subTest(frame=invalid), self.assertRaises(ProtocolError):
                parse_frame(invalid, key, sender, receiver)
        with self.assertRaises(ProtocolError):
            data_frames(EVENT, b"x" * (MAX_MESSAGE_BYTES + 1), SECRET, ALICE, BOB)

    def test_ack_is_authenticated_and_direction_bound(self):
        frame = ack_frame(EVENT, SECRET, BOB, ALICE)
        self.assertEqual(parse_frame(frame, SECRET, BOB, ALICE), AckFrame(EVENT))
        with self.assertRaises(ProtocolError):
            parse_frame(frame, SECRET, ALICE, BOB)
