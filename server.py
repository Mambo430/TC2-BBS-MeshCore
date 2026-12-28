#!/usr/bin/env python3

"""
TC²-BBS Server for MeshCore by TheCommsChannel (TC²) Modified by Mambo430
Date: 02/03/2026
Version: 0.1.0

MeshCore companion BBS service over USB serial or TCP.
"""

import asyncio
import configparser
import logging
import signal
import sqlite3
import sys

from config_init import initialize_config, init_cli_parser, merge_config, validate_interface
from command_handlers import configure_menus
from db_operations import get_db_connection, initialize_database
from meshcore_transport import MeshCoreTransport
from sync_store import SyncError, configure_peers

# General logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

def display_banner():
    banner = """
████████╗ ██████╗██████╗       ██████╗ ██████╗ ███████╗
╚══██╔══╝██╔════╝╚════██╗      ██╔══██╗██╔══██╗██╔════╝
   ██║   ██║      █████╔╝█████╗██████╔╝██████╔╝███████╗
   ██║   ██║     ██╔═══╝ ╚════╝██╔══██╗██╔══██╗╚════██║
   ██║   ╚██████╗███████╗      ██████╔╝██████╔╝███████║
   ╚═╝    ╚═════╝╚══════╝      ╚═════╝ ╚═════╝ ╚══════╝
MeshCore Version
"""
    print(banner)

def main():
    display_banner()
    args = init_cli_parser()
    config_file = None
    if args.config is not None:
        config_file = args.config
    try:
        system_config = initialize_config(config_file)
    except (OSError, configparser.Error, ValueError) as error:
        logging.error("Unable to load configuration: %s", error)
        return 1

    merge_config(system_config, args)
    try:
        validate_interface(system_config)
    except ValueError as error:
        logging.error("Invalid interface configuration: %s", error)
        return 1
    try:
        configure_menus(system_config['config'])
        initialize_database()
        configure_peers(get_db_connection(), system_config['sync_peers'])
    except SyncError as error:
        logging.error("Invalid sync peer configuration: %s", error)
        return 1
    except (OSError, sqlite3.Error) as error:
        logging.error("Unable to initialize BBS database: %s", error)
        return 1
    logging.info("BBS enabled; synchronization %s",
                 "enabled" if system_config['sync_enabled'] else "disabled")

    try:
        asyncio.run(run_until_stopped(MeshCoreTransport(
            system_config['port'], system_config['allowed_nodes'],
            system_config['announcement_channel'], system_config['sync_peers'],
            discovery_enabled=system_config['discovery_enabled'],
            admin_keys=system_config['admin_keys'],
            pairing_peers=system_config['pairing_peers'],
            auto_accept_keys=system_config['auto_accept_keys'],
            retry_seconds=system_config['retry_seconds'],
            poll_seconds=system_config['poll_seconds'],
            public_channel=system_config['public_channel'],
            public_cooldown_seconds=system_config['public_cooldown_seconds'],
            public_flood_advert=system_config['public_flood_advert'],
            tcp_host=system_config['host'] if system_config['interface_type'] == 'tcp' else None,
            tcp_port=system_config['tcp_port'] if system_config['interface_type'] == 'tcp' else None,
            auto_add_companions=system_config['auto_add_companions'],
        )))
    except (KeyboardInterrupt, asyncio.CancelledError):
        logging.info("Shutting down the server...")


async def run_until_stopped(transport):
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    signal_installed = False
    try:
        try:
            loop.add_signal_handler(signal.SIGTERM, task.cancel)
            signal_installed = True
        except (NotImplementedError, RuntimeError):
            logging.warning("SIGTERM handler unavailable on this platform")
        await transport.run()
    finally:
        if signal_installed:
            loop.remove_signal_handler(signal.SIGTERM)

if __name__ == "__main__":
    sys.exit(main())
