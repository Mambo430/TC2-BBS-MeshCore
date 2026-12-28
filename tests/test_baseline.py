import argparse
import configparser
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import command_handlers
import db_operations
import server
from config_init import initialize_config, merge_config, validate_interface
from message_processing import process_message, utilities_menu_handlers
from utils import user_states


ROOT = Path(__file__).resolve().parents[1]
ALICE = "ab" * 32
BOB = "cd" * 32


def write_config(directory, menu="Q, B, U, X"):
    path = Path(directory) / "custom.ini"
    path.write_text(
        "[interface]\ntype = serial\nport = /dev/ttyUSB0\n"
        "[menu]\n"
        f"main_menu_items = {menu}\n"
        "bbs_menu_items = M, B, X\n"
        "utilities_menu_items = F, X\n"
    )
    return path


class ConfigurationTests(unittest.TestCase):
    def test_help_works_without_a_config_file(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, str(ROOT / "server.py"), "--help"],
                cwd=directory,
                capture_output=True,
                text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--config", result.stdout)

    def test_missing_config_reports_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.ini"
            with self.assertRaisesRegex(FileNotFoundError, "missing.ini"):
                initialize_config(str(path))

    def test_missing_menu_setting_reports_name(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.ini"
            path.write_text("[interface]\ntype = serial\n[menu]\n")
            with self.assertRaisesRegex(ValueError, "main_menu_items"):
                initialize_config(str(path))

    def test_custom_config_is_used_for_menus(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory, menu="Q, X")
            config = initialize_config(str(path))["config"]
            command_handlers.configure_menus(config)
            self.assertEqual(
                command_handlers.build_menu(command_handlers.main_menu_items, "Main"),
                "Main\n[Q]uick Commands\nE[X]IT\n",
            )

    def test_server_reports_bad_config_without_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, str(ROOT / "server.py"), "--config", "missing.ini"],
                cwd=directory,
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing.ini", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_server_reports_invalid_interface_without_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory)
            path.write_text(path.read_text().replace("type = serial", "type = invalid"))
            result = subprocess.run(
                [sys.executable, str(ROOT / "server.py"), "--config", str(path)],
                cwd=directory,
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid interface type", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_server_uses_selected_config_for_serial_port(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory, menu="Q, X")
            transport = MagicMock()
            transport.run = AsyncMock()
            with (
                patch.object(sys, "argv", ["server.py", "--config", str(path)]),
                patch("server.MeshCoreTransport", return_value=transport) as factory,
                patch("server.initialize_database"),
                patch("server.get_db_connection"),
                patch("server.configure_peers"),
            ):
                server.main()
            factory.assert_called_once_with("/dev/ttyUSB0", [], None, {}, discovery_enabled=False,
                                            admin_keys=[], pairing_peers=[], auto_accept_keys=[],
                                            retry_seconds=3600, poll_seconds=21600, public_channel=None,
                                            public_cooldown_seconds=3600, public_flood_advert=True,
                                            tcp_host=None, tcp_port=None, auto_add_companions=True)
            transport.run.assert_awaited_once()

    def test_server_passes_tcp_companion_address_to_transport(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory, menu="Q, X")
            path.write_text(path.read_text().replace(
                "type = serial\nport = /dev/ttyUSB0", "type = tcp\nhost = 10.0.30.170\ntcp_port = 5000"))
            transport = MagicMock()
            transport.run = AsyncMock()
            with (
                patch.object(sys, "argv", ["server.py", "--config", str(path)]),
                patch("server.MeshCoreTransport", return_value=transport) as factory,
                patch("server.initialize_database"),
                patch("server.get_db_connection"),
                patch("server.configure_peers"),
            ):
                server.main()
            self.assertIsNone(factory.call_args.args[0])
            self.assertEqual(factory.call_args.kwargs["tcp_host"], "10.0.30.170")
            self.assertEqual(factory.call_args.kwargs["tcp_port"], 5000)
            transport.run.assert_awaited_once()

    def test_tcp_interface_requires_host_and_valid_port(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory)
            path.write_text(path.read_text().replace(
                "type = serial\nport = /dev/ttyUSB0", "type = tcp\ntcp_port = 5000"))
            system_config = initialize_config(str(path))
            with self.assertRaisesRegex(ValueError, "host"):
                validate_interface(merge_config(system_config, argparse.Namespace(
                    interface_type=None, port=None, host=None, tcp_port=None)))
            path.write_text(path.read_text().replace("tcp_port = 5000", "host = 10.0.30.170\ntcp_port = 70000"))
            with self.assertRaisesRegex(ValueError, "TCP port"):
                validate_interface(initialize_config(str(path)))
            path.write_text(path.read_text().replace("70000", "5000"))
            validate_interface(initialize_config(str(path)))

    def test_discovery_channel_setup_is_opt_in(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory)
            self.assertFalse(initialize_config(str(path))["discovery_enabled"])
            path.write_text(path.read_text() + "\n[discovery]\nenabled = true\n")
            self.assertTrue(initialize_config(str(path))["discovery_enabled"])
            path.write_text(path.read_text().replace("enabled = true", "enabled = invalid"))
            with self.assertRaises(ValueError):
                initialize_config(str(path))

    def test_companion_auto_add_defaults_on_and_can_be_disabled(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory)
            self.assertTrue(initialize_config(str(path))["auto_add_companions"])
            path.write_text(path.read_text().replace("type = serial", "type = serial\nauto_add_companions = false"))
            self.assertFalse(initialize_config(str(path))["auto_add_companions"])
            transport = MagicMock()
            transport.run = AsyncMock()
            with (
                patch.object(sys, "argv", ["server.py", "--config", str(path)]),
                patch("server.MeshCoreTransport", return_value=transport) as factory,
                patch("server.initialize_database"),
                patch("server.get_db_connection"),
                patch("server.configure_peers"),
            ):
                server.main()
            self.assertFalse(factory.call_args.kwargs["auto_add_companions"])

    def test_server_passes_discovery_setting_to_transport(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory)
            path.write_text(path.read_text() + "\n[discovery]\nenabled = true\n")
            transport = MagicMock()
            transport.run = AsyncMock()
            with (
                patch.object(sys, "argv", ["server.py", "--config", str(path)]),
                patch("server.MeshCoreTransport", return_value=transport) as factory,
                patch("server.initialize_database"),
                patch("server.get_db_connection"),
                patch("server.configure_peers"),
            ):
                server.main()
            factory.assert_called_once_with("/dev/ttyUSB0", [], None, {}, discovery_enabled=True,
                                            admin_keys=[], pairing_peers=[], auto_accept_keys=[],
                                            retry_seconds=3600, poll_seconds=21600, public_channel=None,
                                            public_cooldown_seconds=3600, public_flood_advert=True,
                                            tcp_host=None, tcp_port=None, auto_add_companions=True)

    def test_auto_accept_keys_must_be_pinned_pairing_peers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory)
            key = "ab" * 32
            path.write_text(path.read_text() + f"\n[discovery]\nenabled = true\nauto_accept_keys = {key}\n")
            with self.assertRaises(ValueError):
                initialize_config(str(path))
            path.write_text(path.read_text() + f"pairing_peers = {key}\n")
            self.assertEqual(initialize_config(str(path))["auto_accept_keys"], [key])

    def test_announcement_channel_is_optional_and_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory)
            self.assertIsNone(initialize_config(str(path))["announcement_channel"])
            path.write_text(path.read_text() + "\n[announcements]\nchannel = 0\n")
            self.assertEqual(initialize_config(str(path))["announcement_channel"], 0)
            path.write_text(path.read_text().replace("channel = 0", "channel = 256"))
            with self.assertRaisesRegex(ValueError, "channel"):
                initialize_config(str(path))

    def test_sync_requires_distinct_peers_and_secret_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory)
            path.write_text(path.read_text() + f"\n[sync]\nenabled = true\nbbs_nodes = {ALICE}\n")
            with self.assertRaisesRegex(ValueError, "secret_file"):
                initialize_config(str(path))
            secret = Path(directory) / "peer.key"
            secret.write_text("01" * 32)
            with path.open("a") as stream:
                stream.write(f"\n[sync.peer.{ALICE}]\nsecret_file = peer.key\n")
            self.assertEqual(initialize_config(str(path))["sync_peers"], {ALICE: bytes.fromhex("01" * 32)})
            secret.write_text("abc")
            with self.assertRaisesRegex(ValueError, "secret"):
                initialize_config(str(path))

class FakeInterface:
    bbs_nodes = []
    allowed_nodes = []
    contacts = {ALICE: {"public_key": ALICE, "adv_name": "Alice"}}


class MenuTests(unittest.TestCase):
    def setUp(self):
        user_states.clear()
        config = configparser.ConfigParser()
        config.read(ROOT / "example_config.ini")
        command_handlers.configure_menus(config)

    def tearDown(self):
        user_states.clear()

    @patch("command_handlers.get_mail", return_value=[])
    @patch("command_handlers.send_message")
    def test_direct_message_opens_menu_then_bbs_menu(self, send, get_mail):
        interface = FakeInterface()
        process_message(ALICE, "hello", interface)
        self.assertIn("[B]BS", send.call_args.args[0])
        self.assertEqual(send.call_args.args[1], ALICE)
        get_mail.assert_called_once_with(ALICE)

        process_message(ALICE, "b", interface)
        self.assertIn("[M]ail", send.call_args.args[0])
        self.assertEqual(user_states[ALICE]["menu"], "bbs")

    def test_utilities_do_not_expose_unavailable_node_telemetry(self):
        menu = command_handlers.build_menu(["S", "F", "W", "X"], "Utilities")
        self.assertEqual(menu, "Utilities\n[F]ortune\nE[X]IT\n")
        self.assertNotIn("s", utilities_menu_handlers)
        self.assertNotIn("w", utilities_menu_handlers)


class DatabaseBaselineTests(unittest.TestCase):
    def test_mail_and_bulletins_can_be_stored_and_read(self):
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        with patch("db_operations.get_db_connection", return_value=connection):
            db_operations.initialize_database()
            db_operations.add_bulletin("General", "Alice", "News", "Hello", [], None)
            mail_id = db_operations.add_mail(ALICE, "Alice", BOB, "Hi", "Message", [], None)

            bulletin = db_operations.get_bulletins("General")[0]
            self.assertEqual(db_operations.get_bulletin_content(bulletin[0])[3], "Hello")
            mail = db_operations.get_mail(BOB)[0]
            self.assertEqual(db_operations.get_mail(ALICE), [])
            self.assertEqual(mail[4], mail_id)
            self.assertEqual(db_operations.get_mail_content(mail[0], BOB)[3], "Message")
            self.assertIsNone(db_operations.get_mail_content(mail[0], ALICE))
            self.assertEqual(db_operations.get_sender_id_by_mail_id(mail[0], BOB), ALICE)
            self.assertIsNone(db_operations.get_sender_id_by_mail_id(mail[0], ALICE))
            self.assertFalse(db_operations.delete_mail(mail_id, ALICE, [], None))
            self.assertEqual(len(db_operations.get_mail(BOB)), 1)
            self.assertTrue(db_operations.delete_mail(mail_id, BOB, [], None))

    def test_urgent_bulletin_is_stored(self):
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        with patch("db_operations.get_db_connection", return_value=connection):
            db_operations.initialize_database()
            db_operations.add_bulletin("Urgent", "Alice", "News", "Hello", [], None)
            self.assertEqual(len(db_operations.get_bulletins("Urgent")), 1)

    def test_new_database_file_is_owner_only_and_umask_is_restored(self):
        with tempfile.TemporaryDirectory() as directory:
            previous_umask = os.umask(0o022)
            self.addCleanup(os.umask, previous_umask)
            path = Path(directory) / "bulletins.db"
            with patch.object(db_operations, "DATABASE_PATH", str(path)), \
                    patch.object(db_operations, "thread_local", threading.local()) as local:
                db_operations.get_db_connection().execute("CREATE TABLE probe (x)")
                local.connection.close()
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(os.umask(0o022), 0o022)


if __name__ == "__main__":
    unittest.main()
