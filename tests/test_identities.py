import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from command_handlers import handle_mail_steps, handle_post_bulletin_command
from config_init import initialize_config
from identities import matching_contacts, normalize_public_key
from utils import get_node_info, get_user_state, update_user_state, user_states


ALICE = "ab" * 32
BOB = "cd" * 32


class ContactIdentityTests(unittest.TestCase):
    def tearDown(self):
        user_states.clear()

    def test_only_full_public_keys_are_accepted_and_normalized(self):
        self.assertEqual(normalize_public_key(ALICE.upper()), ALICE)
        for invalid in ("!12345678", ALICE[:12], "", 123):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                normalize_public_key(invalid)

    def test_sessions_and_duplicate_names_use_distinct_keys(self):
        interface = type("Interface", (), {"contacts": {
            ALICE: {"public_key": ALICE, "adv_name": "Same"},
            BOB: {"public_key": BOB, "adv_name": "Same"},
        }})()
        update_user_state(ALICE.upper(), {"step": 1})
        update_user_state(BOB, {"step": 2})
        self.assertEqual(get_user_state(ALICE)["step"], 1)
        self.assertEqual(get_user_state(BOB)["step"], 2)
        self.assertEqual(len(get_node_info(interface, "same")), 2)
        self.assertEqual(get_node_info(interface, ALICE)[0]["public_key"], ALICE)
        self.assertEqual(matching_contacts(interface.contacts, ALICE[:12])[0]["public_key"], ALICE)

    def test_quick_urgent_post_checks_full_key_allow_list(self):
        interface = type("Interface", (), {
            "contacts": {ALICE: {"public_key": ALICE, "adv_name": "Alice"}},
            "allowed_nodes": [BOB],
        })()
        with patch("command_handlers.send_message") as send, patch("command_handlers.add_bulletin") as add:
            handle_post_bulletin_command(ALICE, "PB,,Urgent,,Subject,,Content", interface, [])
        add.assert_not_called()
        self.assertIn("permission", send.call_args.args[0])

    def test_duplicate_names_allow_selection_by_full_contact_key(self):
        interface = type("Interface", (), {"contacts": {
            ALICE: {"public_key": ALICE, "adv_name": "Same"},
            BOB: {"public_key": BOB, "adv_name": "Same"},
        }})()
        with patch("command_handlers.send_message"):
            handle_mail_steps(ALICE, "Same", 3, {}, interface, [])
            state = get_user_state(ALICE)
            handle_mail_steps(ALICE, "1", 6, state, interface, [])
        self.assertEqual(get_user_state(ALICE)["recipient_id"], BOB)

    def test_configuration_rejects_invalid_ids_and_normalizes_full_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.ini"
            base = ("[interface]\ntype=serial\n[menu]\nmain_menu_items=X\n"
                    "bbs_menu_items=X\nutilities_menu_items=X\n")
            path.write_text(base + f"[allow_list]\nallowed_nodes={ALICE.upper()}\n")
            self.assertEqual(initialize_config(str(path))["allowed_nodes"], [ALICE])
            path.write_text(base + "[sync]\nbbs_nodes=!12345678\n")
            with self.assertRaisesRegex(ValueError, "bbs_nodes"):
                initialize_config(str(path))

    def test_sync_without_static_peers_requires_discovery(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.ini"
            base = ("[interface]\ntype=serial\n[menu]\nmain_menu_items=X\n"
                    "bbs_menu_items=X\nutilities_menu_items=X\n[sync]\nenabled=true\n")
            path.write_text(base)
            with self.assertRaisesRegex(ValueError, "bbs_nodes"):
                initialize_config(str(path))
            path.write_text(base + "[discovery]\nenabled=true\n")
            config = initialize_config(str(path))
            self.assertTrue(config["sync_enabled"])
            self.assertEqual(config["sync_peers"], {})
