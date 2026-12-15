import unittest

from discovery_protocol import (
    Announcement, DiscoveryProtocolError, PairingRequest, PairingResponse,
    PairingStatus, announcement_frame, pairing_request_frame,
    pairing_response_frame, parse_announcement, parse_pairing_frame,
)
from sync_protocol import MAX_FRAME_BYTES


KEY = "ab" * 32
REQUEST_ID = "0123456789abcdef" * 2


class DiscoveryProtocolTests(unittest.TestCase):
    def test_announcement_round_trip_and_canonical_key(self):
        frame = announcement_frame(KEY.upper())
        self.assertEqual(frame, f"~BD1|A|{KEY}")
        self.assertEqual(parse_announcement(frame), Announcement(KEY))
        self.assertEqual(len(frame.encode("utf-8")), 71)
        self.assertLessEqual(len(frame.encode("utf-8")), MAX_FRAME_BYTES)

    def test_pairing_request_and_all_statuses_round_trip(self):
        request = pairing_request_frame(REQUEST_ID)
        self.assertEqual(request, f"~BH1|Q|{REQUEST_ID}")
        self.assertEqual(parse_pairing_frame(request), PairingRequest(REQUEST_ID))
        for status in PairingStatus:
            with self.subTest(status=status):
                frame = pairing_response_frame(REQUEST_ID, status)
                self.assertEqual(frame, f"~BH1|S|{REQUEST_ID}|{status.value}")
                self.assertEqual(parse_pairing_frame(frame), PairingResponse(REQUEST_ID, status))
                self.assertEqual(len(frame.encode("utf-8")), 41)
                self.assertLessEqual(len(frame.encode("utf-8")), MAX_FRAME_BYTES)

    def test_rejects_malformed_announcements(self):
        for frame in (
            f"~BD1|A|{KEY.upper()}",
            f"~BD1|A|{KEY[:-2]}",
            f"~BD1|A|{KEY}|extra",
            "~BD2|A|" + KEY,
            "~BD1|A|" + "é" * 64,
            "x" * (MAX_FRAME_BYTES + 1),
        ):
            with self.subTest(frame=frame), self.assertRaises(DiscoveryProtocolError):
                parse_announcement(frame)

    def test_rejects_malformed_pairing_frames_and_statuses(self):
        for frame in (
            f"~BH1|Q|{REQUEST_ID.upper()}",
            f"~BH1|Q|{REQUEST_ID}|extra",
            f"~BH1|S|{REQUEST_ID}|X",
            f"~BH2|Q|{REQUEST_ID}",
            "~BH1|S|bad|P",
        ):
            with self.subTest(frame=frame), self.assertRaises(DiscoveryProtocolError):
                parse_pairing_frame(frame)
        with self.assertRaises(DiscoveryProtocolError):
            pairing_response_frame(REQUEST_ID, "A")
