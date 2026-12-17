"""SQLite storage for people, devices and a few settings."""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    level TEXT NOT NULL DEFAULT 'teen',
    blocked_services TEXT NOT NULL DEFAULT '[]',
    youtube_restricted INTEGER NOT NULL DEFAULT 1,
    paused INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    name TEXT,
    name_source TEXT,
    ip TEXT,
    person_id INTEGER REFERENCES people(id) ON DELETE SET NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    infrastructure INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- What each device looks up: apps/sites it uses ('use') and device-type hints ('hint').
CREATE TABLE IF NOT EXISTS device_activity (
    mac TEXT NOT NULL,
    kind TEXT NOT NULL,
    item TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (mac, kind, item)
);
"""

LEVELS = ("adult", "teen", "child")


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalize_mac(mac: str) -> str:
    """'aa-bb-cc-dd-ee-ff' / 'aa:bb:..' -> 'AA:BB:CC:DD:EE:FF'."""
    hexdigits = "".join(ch for ch in mac if ch.isalnum()).upper()
    if len(hexdigits) != 12 or any(ch not in "0123456789ABCDEF" for ch in hexdigits):
        raise ValueError(f"not a MAC address: {mac!r}")
    return ":".join(hexdigits[i:i + 2] for i in range(0, 12, 2))


def is_randomized_mac(mac: str) -> bool:
    """True for 'private' Wi-Fi addresses (locally administered bit set)."""
    try:
        return int(normalize_mac(mac)[1], 16) & 0b0010 != 0
    except ValueError:
        return False


@dataclass
class Person:
    id: int
    name: str
    level: str
    blocked_services: list[str]
    youtube_restricted: bool
    paused: bool
    created_at: str

    @property
    def protected(self) -> bool:
        return self.level != "adult"


@dataclass
class Device:
    mac: str
    name: str | None
    name_source: str | None
    ip: str | None
    person_id: int | None
    first_seen: str
    last_seen: str
    infrastructure: bool

    @property
    def randomized(self) -> bool:
        return is_randomized_mac(self.mac)

    @property
    def label(self) -> str:
        return self.name or f"Unnamed device ({self.mac[-8:]})"


@dataclass
class UnassignedPolicy:
    """Rules for every device that isn't assigned to a person."""
    level: str = "teen"
    blocked_services: list[str] = field(default_factory=list)
    youtube_restricted: bool = True
    paused: bool = False

    @property
    def protected(self) -> bool:
        return True


class DB:
    def __init__(self, path: Path | str):
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:  # never close underneath another thread's query
            self._conn.close()

    def _exec(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def _all(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    # ---- key/value -------------------------------------------------------
    def get_kv(self, key: str, default: Any = None) -> Any:
        rows = self._all("SELECT value FROM kv WHERE key = ?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    def set_kv(self, key: str, value: Any) -> None:
        self._exec(
            "INSERT INTO kv(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, json.dumps(value)),
        )

    # ---- people ----------------------------------------------------------
    @staticmethod
    def _person(row: sqlite3.Row) -> Person:
        return Person(
            id=row["id"],
            name=row["name"],
            level=row["level"],
            blocked_services=json.loads(row["blocked_services"]),
            youtube_restricted=bool(row["youtube_restricted"]),
            paused=bool(row["paused"]),
            created_at=row["created_at"],
        )

    def people(self) -> list[Person]:
        return [self._person(r) for r in self._all("SELECT * FROM people ORDER BY name COLLATE NOCASE")]

    def person(self, person_id: int) -> Person | None:
        rows = self._all("SELECT * FROM people WHERE id = ?", (person_id,))
        return self._person(rows[0]) if rows else None

    def add_person(self, name: str, level: str, blocked_services: list[str]) -> int:
        if level not in LEVELS:
            raise ValueError(f"unknown level {level!r}")
        cur = self._exec(
            "INSERT INTO people(name, level, blocked_services, created_at) VALUES(?, ?, ?, ?)",
            (name, level, json.dumps(sorted(set(blocked_services))), now_iso()),
        )
        return int(cur.lastrowid)

    def update_person(self, person_id: int, *, name: str | None = None, level: str | None = None,
                      blocked_services: list[str] | None = None,
                      youtube_restricted: bool | None = None, paused: bool | None = None) -> None:
        sets, params = [], []
        if name is not None:
            sets.append("name = ?"); params.append(name)
        if level is not None:
            if level not in LEVELS:
                raise ValueError(f"unknown level {level!r}")
            sets.append("level = ?"); params.append(level)
        if blocked_services is not None:
            sets.append("blocked_services = ?"); params.append(json.dumps(sorted(set(blocked_services))))
        if youtube_restricted is not None:
            sets.append("youtube_restricted = ?"); params.append(int(youtube_restricted))
        if paused is not None:
            sets.append("paused = ?"); params.append(int(paused))
        if sets:
            params.append(person_id)
            self._exec(f"UPDATE people SET {', '.join(sets)} WHERE id = ?", tuple(params))

    def delete_person(self, person_id: int) -> None:
        self._exec("DELETE FROM people WHERE id = ?", (person_id,))

    # ---- unassigned policy ----------------------------------------------
    def unassigned_policy(self) -> UnassignedPolicy:
        raw = self.get_kv("unassigned_policy") or {}
        policy = UnassignedPolicy()
        for key, value in raw.items():
            if hasattr(policy, key):
                setattr(policy, key, value)
        if policy.level not in ("teen", "child"):
            policy.level = "teen"
        return policy

    def save_unassigned_policy(self, policy: UnassignedPolicy) -> None:
        self.set_kv("unassigned_policy", {
            "level": policy.level,
            "blocked_services": sorted(set(policy.blocked_services)),
            "youtube_restricted": bool(policy.youtube_restricted),
            "paused": bool(policy.paused),
        })

    # ---- devices ---------------------------------------------------------
    @staticmethod
    def _device(row: sqlite3.Row) -> Device:
        return Device(
            mac=row["mac"], name=row["name"], name_source=row["name_source"], ip=row["ip"],
            person_id=row["person_id"], first_seen=row["first_seen"], last_seen=row["last_seen"],
            infrastructure=bool(row["infrastructure"]),
        )

    def devices(self) -> list[Device]:
        return [self._device(r) for r in self._all("SELECT * FROM devices ORDER BY last_seen DESC")]

    def device(self, mac: str) -> Device | None:
        rows = self._all("SELECT * FROM devices WHERE mac = ?", (normalize_mac(mac),))
        return self._device(rows[0]) if rows else None

    def devices_of(self, person_id: int) -> list[Device]:
        return [self._device(r) for r in self._all(
            "SELECT * FROM devices WHERE person_id = ? ORDER BY name COLLATE NOCASE", (person_id,))]

    def record_sighting(self, mac: str, ip: str | None, *, seen: bool = True,
                        name: str | None = None, name_source: str | None = None,
                        infrastructure: bool | None = None) -> bool:
        """Insert or refresh a device. Returns True when the device is new.

        A name is only applied if the user hasn't named the device themselves.
        The IP is taken away from any other device that still had it on record.
        """
        mac = normalize_mac(mac)
        ts = now_iso()
        with self._lock:
            row = self._conn.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
            if ip:
                self._conn.execute("UPDATE devices SET ip = NULL WHERE ip = ? AND mac != ?", (ip, mac))
            if row is None:
                self._conn.execute(
                    "INSERT INTO devices(mac, name, name_source, ip, first_seen, last_seen, infrastructure) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?)",
                    (mac, name, name_source if name else None, ip, ts, ts, int(bool(infrastructure))),
                )
                self._conn.commit()
                return True
            sets, params = [], []
            if ip:
                sets.append("ip = ?"); params.append(ip)
            if seen:
                sets.append("last_seen = ?"); params.append(ts)
            if name and row["name_source"] != "user" and (row["name"] != name):
                # Router-given names beat reverse-DNS guesses, never the user's own.
                if not (row["name_source"] == "deco" and name_source == "dns"):
                    sets.append("name = ?"); params.append(name)
                    sets.append("name_source = ?"); params.append(name_source)
            if infrastructure is not None:
                sets.append("infrastructure = ?"); params.append(int(infrastructure))
            if sets:
                params.append(mac)
                self._conn.execute(f"UPDATE devices SET {', '.join(sets)} WHERE mac = ?", tuple(params))
            self._conn.commit()
            return False

    def update_device(self, mac: str, *, name: str | None = None, person_id: int | None | str = "keep") -> None:
        mac = normalize_mac(mac)
        if name is not None:
            name = name.strip()
            self._exec("UPDATE devices SET name = ?, name_source = ? WHERE mac = ?",
                       (name or None, "user" if name else None, mac))
        if person_id != "keep":
            self._exec("UPDATE devices SET person_id = ? WHERE mac = ?", (person_id, mac))

    def forget_device(self, mac: str) -> None:
        mac = normalize_mac(mac)
        with self._lock:
            self._conn.execute("DELETE FROM device_activity WHERE mac = ?", (mac,))
            self._conn.execute("DELETE FROM devices WHERE mac = ?", (mac,))
            self._conn.commit()

    # ---- what devices look up ----------------------------------------------
    def add_activity(self, counts: dict[str, dict[tuple[str, str], int]], *,
                     keep: int = 40, max_age_days: int = 30) -> None:
        """Add {mac: {(kind, item): hits}} and drop old or minor entries."""
        ts = now_iso()
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).replace(microsecond=0).isoformat()
        with self._lock:
            for mac, items in counts.items():
                for (kind, item), hits in items.items():
                    self._conn.execute(
                        "INSERT INTO device_activity(mac, kind, item, hits, last_seen) VALUES(?, ?, ?, ?, ?) "
                        "ON CONFLICT(mac, kind, item) DO UPDATE SET hits = hits + excluded.hits, "
                        "last_seen = excluded.last_seen",
                        (normalize_mac(mac), kind, item, hits, ts))
            self._conn.execute("DELETE FROM device_activity WHERE last_seen < ?", (cutoff,))
            self._conn.execute(
                "DELETE FROM device_activity WHERE rowid IN (SELECT rowid FROM ("
                "  SELECT rowid, ROW_NUMBER() OVER (PARTITION BY mac, kind ORDER BY hits DESC, item) AS n"
                "  FROM device_activity) WHERE n > ?)", (keep,))
            self._conn.commit()

    def activity(self) -> dict[str, dict[str, list[tuple[str, int]]]]:
        """{mac: {"uses": [(item, hits), ...], "hints": [...]}}, most hits first."""
        out: dict[str, dict[str, list[tuple[str, int]]]] = {}
        for r in self._all("SELECT mac, kind, item, hits FROM device_activity ORDER BY hits DESC, item"):
            key = "uses" if r["kind"] == "use" else "hints"
            out.setdefault(r["mac"], {"uses": [], "hints": []})[key].append((r["item"], r["hits"]))
        return out
