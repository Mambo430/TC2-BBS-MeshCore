import logging
import os
import sqlite3
import threading
import uuid
from datetime import datetime

from identities import normalize_public_key
from pairing_store import initialize_pairing
from sync_store import initialize_sync


DATABASE_PATH = 'bulletins.db'
thread_local = threading.local()

def get_db_connection():
    if not hasattr(thread_local, 'connection'):
        # Create a new database file as owner-only so secrets are never world-readable,
        # even briefly before restrict_database_permissions() runs.
        previous_umask = os.umask(0o077)
        try:
            thread_local.connection = sqlite3.connect(DATABASE_PATH)
        finally:
            os.umask(previous_umask)
    return thread_local.connection

def initialize_database():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS bulletins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    board TEXT NOT NULL,
                    sender_short_name TEXT NOT NULL,
                    date TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    content TEXT NOT NULL,
                    unique_id TEXT NOT NULL
                )''')
    c.execute('''CREATE TABLE IF NOT EXISTS mail (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender TEXT NOT NULL,
                    sender_short_name TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    date TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    content TEXT NOT NULL,
                    unique_id TEXT NOT NULL
                );''')
    c.execute('''CREATE TABLE IF NOT EXISTS channels (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL
                );''')
    conn.commit()
    initialize_sync(conn)
    initialize_pairing(conn)
    restrict_database_permissions()
    print("Database schema initialized.")

def restrict_database_permissions():
    """Limit the database and its SQLite side files to the owning service user.

    The database holds handshake-derived sync secrets, so it must not be readable by others.
    """
    for suffix in ("", "-journal", "-wal", "-shm"):
        path = DATABASE_PATH + suffix
        if os.path.exists(path):
            os.chmod(path, 0o600)

def add_channel(name, url, bbs_nodes=None, interface=None):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("INSERT INTO channels (name, url) VALUES (?, ?)", (name, url))
    conn.commit()

    if bbs_nodes:
        logging.warning("Channel synchronization is not available")


def get_channels():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT name, url FROM channels")
    return c.fetchall()



def add_bulletin(board, sender_short_name, subject, content, bbs_nodes, interface, unique_id=None):
    conn = get_db_connection()
    c = conn.cursor()
    date = datetime.now().strftime('%Y-%m-%d %H:%M')
    if not unique_id:
        unique_id = str(uuid.uuid4())
    c.execute(
        "INSERT INTO bulletins (board, sender_short_name, date, subject, content, unique_id) VALUES (?, ?, ?, ?, ?, ?)",
        (board, sender_short_name, date, subject, content, unique_id))
    conn.commit()
    return unique_id


def get_bulletins(board):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, subject, sender_short_name, date, unique_id FROM bulletins WHERE board = ? COLLATE NOCASE", (board,))
    return c.fetchall()

def get_bulletin_content(bulletin_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT sender_short_name, date, subject, content, unique_id FROM bulletins WHERE id = ?", (bulletin_id,))
    return c.fetchone()


def delete_bulletin(bulletin_id, bbs_nodes, interface):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("DELETE FROM bulletins WHERE id = ?", (bulletin_id,))
    conn.commit()

def add_mail(sender_id, sender_short_name, recipient_id, subject, content, bbs_nodes, interface, unique_id=None):
    sender_id = normalize_public_key(sender_id)
    recipient_id = normalize_public_key(recipient_id)
    conn = get_db_connection()
    c = conn.cursor()
    date = datetime.now().strftime('%Y-%m-%d %H:%M')
    if not unique_id:
        unique_id = str(uuid.uuid4())
    c.execute("INSERT INTO mail (sender, sender_short_name, recipient, date, subject, content, unique_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
              (sender_id, sender_short_name, recipient_id, date, subject, content, unique_id))
    conn.commit()
    return unique_id

def get_mail(recipient_id):
    recipient_id = normalize_public_key(recipient_id)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, sender_short_name, subject, date, unique_id FROM mail WHERE recipient = ?", (recipient_id,))
    return c.fetchall()

def get_mail_content(mail_id, recipient_id):
    recipient_id = normalize_public_key(recipient_id)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT sender_short_name, date, subject, content, unique_id FROM mail WHERE id = ? and recipient = ?", (mail_id, recipient_id,))
    return c.fetchone()

def delete_mail(unique_id, recipient_id, bbs_nodes, interface):
    recipient_id = normalize_public_key(recipient_id)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("DELETE FROM mail WHERE unique_id = ? and recipient = ?", (unique_id, recipient_id))
    deleted = c.rowcount > 0
    conn.commit()
    if not deleted:
        logging.warning("Mail not found or recipient not authorized")
    return deleted


def get_sender_id_by_mail_id(mail_id, recipient_id):
    recipient_id = normalize_public_key(recipient_id)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT sender FROM mail WHERE id = ? AND recipient = ?", (mail_id, recipient_id))
    result = c.fetchone()
    if result:
        try:
            return normalize_public_key(result[0])
        except ValueError:
            logging.warning("Mail sender has no mapped MeshCore identity")
    return None
