import configparser
from typing import Any
import argparse
from pathlib import Path

from identities import normalize_public_key
from pairing_store import POLL_SECONDS, RETRY_SECONDS


def init_cli_parser() -> argparse.Namespace:
    """Function build the CLI parser and parses the arguments.

    Returns:
        argparse.ArgumentParser: Argparse namespace with processed CLI args
    """
    parser = argparse.ArgumentParser(description="MeshCore BBS service")
    
    parser.add_argument(
        "--config", "-c",
        action="store",
        help="System configuration file",
        default=None)
    
    parser.add_argument(
        "--interface-type", "-i",
        action="store",
        choices=['serial', 'tcp'],
        help="Node interface type",
        default=None)
    
    parser.add_argument(
        "--port", "-p",
        action="store",
        help="Serial port",
        default=None)

    parser.add_argument(
        "--host",
        action="store",
        help="Companion TCP host (tcp interface)",
        default=None)

    parser.add_argument(
        "--tcp-port",
        action="store",
        type=int,
        help="Companion TCP port (tcp interface)",
        default=None)
    
    args = parser.parse_args()
    
    return args
    
    
def merge_config(system_config:dict[str, Any], args:argparse.Namespace) -> dict[str, Any]:
    """Function merges configuration read from the config file and provided on the CLI.
    
    CLI arguments override values defined in the config file.
    system_config argument is mutated by the function.

    Args:
        system_config (dict[str, Any]): System config dict returned by initialize_config()
        args (argparse.Namespace): argparse namespace with parsed CLI args

    Returns:
        dict[str, Any]: system config dict with merged configurations
    """
    
    if args.interface_type is not None:
        system_config['interface_type'] = args.interface_type
        
    if args.port is not None:
        system_config['port'] = args.port

    if args.host is not None:
        system_config['host'] = args.host

    if args.tcp_port is not None:
        system_config['tcp_port'] = args.tcp_port
        
    return system_config


def validate_interface(system_config: dict[str, Any]) -> None:
    """Checks that the selected interface type has the settings it needs.

    Args:
        system_config (dict[str, Any]): System config dict after merge_config()

    Raises:
        ValueError: If the interface type is unknown or a required setting is missing or out of range.
    """
    interface_type = system_config['interface_type']
    if interface_type == 'serial':
        if not system_config['port']:
            raise ValueError("serial port is required; set [interface] port or --port")
    elif interface_type == 'tcp':
        if not system_config['host']:
            raise ValueError("TCP host is required; set [interface] host or --host")
        if not system_config['tcp_port'] or not 1 <= system_config['tcp_port'] <= 65535:
            raise ValueError("TCP port must be between 1 and 65535; set [interface] tcp_port or --tcp-port")
    else:
        raise ValueError(f"Invalid interface type '{interface_type}': expected serial or tcp")


def initialize_config(config_file: str = None) -> dict[str, Any]:
    """
    Function reads and parses system configuration file

    Returns a dict with the following entries:
    config - parsed config file
    interface_type - type of the active interface ('serial' or 'tcp')
    port - serial port name for serial interface
    host, tcp_port - companion address for tcp interface
    bbs_nodes - list of peer nodes to sync with

    Args:
        config_file (str, optional): Path to config file. Function reads from './config.ini' if this arg is set to None. Defaults to None.

    Returns:
        dict: dict with system configuration, ad described above
    """
    config = configparser.ConfigParser()

    if config_file is None:
        config_file = "config.ini"
    with open(config_file, encoding='utf-8') as config_stream:
        config.read_file(config_stream)

    for section, option in (
        ('interface', 'type'),
        ('menu', 'main_menu_items'),
        ('menu', 'bbs_menu_items'),
        ('menu', 'utilities_menu_items'),
    ):
        if not config.has_option(section, option) or not config.get(section, option).strip():
            raise ValueError(f"Missing required configuration option [{section}] {option}")

    interface_type = config['interface']['type']
    port = config['interface'].get('port', None)
    host = config['interface'].get('host', None)
    tcp_port = config.getint('interface', 'tcp_port', fallback=None)
    auto_add_companions = config.getboolean('interface', 'auto_add_companions', fallback=True)

    def read_keys(section, option):
        value = config.get(section, option, fallback='').strip()
        if not value:
            return []
        try:
            return [normalize_public_key(key.strip()) for key in value.split(',')]
        except ValueError as error:
            raise ValueError(f"Invalid [{section}] {option}: {error}") from error

    bbs_nodes = read_keys('sync', 'bbs_nodes')
    sync_peers = {}
    discovery_enabled = config.getboolean('discovery', 'enabled', fallback=False)
    sync_enabled = config.getboolean('sync', 'enabled', fallback=False)
    if sync_enabled:
        if not bbs_nodes and not discovery_enabled:
            raise ValueError("[sync] bbs_nodes must list peers when discovery is disabled")
        if len(set(bbs_nodes)) != len(bbs_nodes):
            raise ValueError("[sync] bbs_nodes must contain distinct peer public keys")
        if len({key[:12] for key in bbs_nodes}) != len(bbs_nodes):
            raise ValueError("[sync] peer public-key prefixes must be distinct")
        for peer in bbs_nodes:
            section = f"sync.peer.{peer}"
            if not config.has_option(section, 'secret_file'):
                raise ValueError(f"Missing secret_file for sync peer {peer}")
            secret_path = Path(config.get(section, 'secret_file'))
            if not secret_path.is_absolute():
                secret_path = Path(config_file).resolve().parent / secret_path
            try:
                encoded = secret_path.read_text(encoding="ascii").strip()
                secret = bytes.fromhex(encoded)
            except (UnicodeError, ValueError) as error:
                raise ValueError(f"Invalid secret file for sync peer {peer}") from error
            if len(encoded) != 64 or len(secret) != 32:
                raise ValueError(f"Sync peer {peer} requires a 32-byte hexadecimal secret")
            sync_peers[peer] = secret
        if len(set(sync_peers.values())) != len(sync_peers):
            raise ValueError("Each sync peer must use a distinct shared secret")
    allowed_nodes = read_keys('allow_list', 'allowed_nodes')
    announcement_channel = None
    if config.has_option('announcements', 'channel'):
        announcement_channel = config.getint('announcements', 'channel')
        if not 0 <= announcement_channel <= 255:
            raise ValueError("[announcements] channel must be between 0 and 255")
    admin_keys = read_keys('discovery', 'admin_keys')
    pairing_peers = read_keys('discovery', 'pairing_peers')
    auto_accept_keys = read_keys('discovery', 'auto_accept_keys')
    if not set(auto_accept_keys) <= set(pairing_peers):
        raise ValueError("[discovery] auto_accept_keys must also be listed in pairing_peers")
    retry_seconds = config.getint('discovery', 'retry_seconds', fallback=RETRY_SECONDS)
    poll_seconds = config.getint('discovery', 'poll_seconds', fallback=POLL_SECONDS)
    for option, value in (('retry_seconds', retry_seconds), ('poll_seconds', poll_seconds)):
        if value < 60:
            raise ValueError(f"[discovery] {option} must be at least 60 seconds")
    public_enabled = config.getboolean('public', 'enabled', fallback=False)
    public_channel = config.getint('public', 'channel_index', fallback=0)
    if not 0 <= public_channel <= 255:
        raise ValueError("[public] channel_index must be between 0 and 255")
    public_cooldown_seconds = config.getint('public', 'cooldown_seconds', fallback=3600)
    if public_cooldown_seconds < 60:
        raise ValueError("[public] cooldown_seconds must be at least 60 seconds")
    public_flood_advert = config.getboolean('public', 'flood_advert', fallback=True)

    return {
        'config': config,
        'interface_type': interface_type,
        'port': port,
        'host': host,
        'tcp_port': tcp_port,
        'auto_add_companions': auto_add_companions,
        'bbs_nodes': bbs_nodes,
        'sync_enabled': sync_enabled,
        'sync_peers': sync_peers,
        'allowed_nodes': allowed_nodes,
        'announcement_channel': announcement_channel,
        'discovery_enabled': discovery_enabled,
        'admin_keys': admin_keys,
        'pairing_peers': pairing_peers,
        'auto_accept_keys': auto_accept_keys,
        'retry_seconds': retry_seconds,
        'poll_seconds': poll_seconds,
        'public_channel': public_channel if public_enabled else None,
        'public_cooldown_seconds': public_cooldown_seconds,
        'public_flood_advert': public_flood_advert,
    }
