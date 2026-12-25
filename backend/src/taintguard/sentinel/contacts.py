"""Saved list of people who receive the incident report."""

from __future__ import annotations

import re

from taintguard.sentinel.store import SentinelStore

MAX_CONTACTS = 20
_EMAIL = re.compile(r"[a-z0-9._%+'-]+@[a-z0-9-]+(\.[a-z0-9-]+)+")
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS contacts (email TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS contacts_initialized (id INTEGER PRIMARY KEY)",
)


def normalize(email: str) -> str:
    """Lower-case and validate one address. Raises ValueError if it is not one."""
    value = email.strip().lower()
    if len(value) > 254 or not _EMAIL.fullmatch(value):
        raise ValueError("Enter a valid email address, like name@company.com")
    return value


class ContactBook:
    """Stored in the Sentinel database. TG_SECURITY_CONTACTS only fills it the first time."""

    def __init__(self, store: SentinelStore, defaults: tuple[str, ...] = ()) -> None:
        self.store = store
        with store._conn() as conn:
            for statement in _SCHEMA:
                conn.execute(statement)
            if defaults and not conn.execute("SELECT 1 FROM contacts_initialized").fetchone():
                for email in defaults:
                    try:
                        conn.execute("INSERT OR IGNORE INTO contacts VALUES (?)", (normalize(email),))
                    except ValueError:
                        continue
                conn.execute("INSERT INTO contacts_initialized VALUES (1)")

    def list(self) -> list[str]:
        with self.store._conn() as conn:
            return [r["email"] for r in conn.execute("SELECT email FROM contacts ORDER BY rowid")]

    def add(self, email: str) -> None:
        value = normalize(email)
        with self.store._conn() as conn:
            if conn.execute("SELECT 1 FROM contacts WHERE email=?", (value,)).fetchone():
                return
            if conn.execute("SELECT COUNT(*) c FROM contacts").fetchone()["c"] >= MAX_CONTACTS:
                raise ValueError(f"You can save up to {MAX_CONTACTS} recipients")
            conn.execute("INSERT INTO contacts VALUES (?)", (value,))
            conn.execute("INSERT OR IGNORE INTO contacts_initialized VALUES (1)")

    def remove(self, email: str) -> bool:
        with self.store._conn() as conn:
            cur = conn.execute("DELETE FROM contacts WHERE email=?", (email.strip().lower(),))
            return cur.rowcount > 0