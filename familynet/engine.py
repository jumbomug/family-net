"""Keeps AdGuard Home (and optionally the Deco) in step with the app's settings.

The app's database is the source of truth. Every sync:
  1. finds devices on the network (ARP table + names AdGuard learned),
  2. makes one AdGuard "persistent client" per person, holding that person's
     device IPs/MACs and rules,
  3. applies pauses: AdGuard refuses DNS for paused devices, and (if
     configured) the Deco blocks them at the router.

Anything not assigned to a person falls under AdGuard's *global* settings,
which this app keeps on the protected "unassigned devices" policy. A new
phone, or one whose private Wi-Fi address just changed, is filtered by
default rather than let through.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable
from urllib.parse import urlparse

from .adguard import AdGuard, AdGuardError
from .clues import classify
from .config import Config
from .db import DB, Device, Person, normalize_mac
from .deco import Deco, DecoError
from .discovery import default_gateway, read_arp
from .policy import AGH_TAG, rules_for

log = logging.getLogger(__name__)

FILTER_LISTS = [
    ("AdGuard DNS filter (ads, trackers, malware)",
     "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"),
    ("HaGeZi NSFW (adult sites)",
     "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/nsfw.txt"),
    ("HaGeZi Encrypted DNS/VPN/Tor/Proxy bypass",
     "https://adguardteam.github.io/HostlistsRegistry/assets/filter_52.txt"),
]

RULES_BEGIN = "! >>> Family Net rules (managed by the Family Net app; edits between these lines are overwritten)"
RULES_END = "! <<< Family Net rules"
MANAGED_RULES = [
    "! Tells Firefox not to switch on its own encrypted DNS, which would skip this filter",
    "||use-application-dns.net^",
    "! iCloud Private Relay hides Safari browsing from the filter",
    "||mask.icloud.com^",
    "||mask-h2.icloud.com^",
]

BLOCKED_REASONS = ["FilteredBlackList", "FilteredParental", "FilteredBlockedService",
                   "FilteredSafeBrowsing", "FilteredInvalid"]
# Mostly ads, trackers and scam sites: they say little about which device is which.
# (Blocked *apps* still count: a phone that keeps trying TikTok is a good clue.)
ACTIVITY_SKIP_REASONS = {"FilteredBlackList", "FilteredParental", "FilteredSafeBrowsing", "FilteredInvalid"}

OWNER_ID = re.compile(r"^fn-p(\d+)$")
DECO_RETRY_SECONDS = 600
BASELINE_EVERY_SECONDS = 6 * 3600


def owner_client_id(person_id: int) -> str:
    """A ClientID that marks an AdGuard client as belonging to a person."""
    return f"fn-p{person_id}"


def merge_managed_rules(existing: list[str]) -> list[str]:
    """Swap in this app's rule block, leaving any other custom rules alone."""
    out, skipping = [], False
    for line in existing:
        if line == RULES_BEGIN:
            skipping = True
            continue
        if line == RULES_END:
            skipping = False
            continue
        if not skipping:
            out.append(line)
    while out and out[-1] == "":
        out.pop()
    return out + [RULES_BEGIN, *MANAGED_RULES, RULES_END]


def read_neighbours(arp_path: str) -> list[tuple[str, str, bool]]:
    """[(ip, MAC, active_recently)] for the local network.

    `ip neigh` tells us whether an entry was confirmed recently; plain
    /proc/net/arp doesn't, so then every entry counts as active.
    """
    if arp_path == "/proc/net/arp" and shutil.which("ip"):
        try:
            raw = subprocess.run(["ip", "-j", "-4", "neigh", "show"], capture_output=True,
                                 text=True, timeout=5, check=True).stdout
            out = []
            for entry in json.loads(raw or "[]"):
                mac, ip = entry.get("lladdr"), entry.get("dst")
                states = set(entry.get("state") or [])
                if not mac or not ip or states & {"FAILED", "INCOMPLETE", "NOARP"}:
                    continue
                try:
                    out.append((ip, normalize_mac(mac), bool(states & {"REACHABLE", "DELAY", "PROBE", "PERMANENT"})))
                except ValueError:
                    continue
            return out
        except (subprocess.SubprocessError, ValueError, OSError):
            log.debug("ip neigh failed; falling back to %s", arp_path, exc_info=True)
    return [(ip, mac, True) for ip, mac in read_arp(arp_path).items()]


def _parse_time(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


@dataclass
class SyncStatus:
    last_sync: float | None = None
    last_error: str | None = None
    warnings: list[str] = field(default_factory=list)
    baseline_warnings: list[str] = field(default_factory=list)
    deco_message: str | None = None
    deco_error: str | None = None
    deco_when: float | None = None


class Engine:
    def __init__(self, cfg: Config, db: DB, agh: AdGuard,
                 deco_factory: Callable[[], Deco] | None = None,
                 neighbours: Callable[[], list[tuple[str, str, bool]]] | None = None):
        self.cfg = cfg
        self.db = db
        self.agh = agh
        if deco_factory is None and cfg.deco_enabled:
            deco_factory = lambda: Deco(cfg.deco_host, cfg.deco_password, verify_ssl=cfg.deco_verify_ssl)  # noqa: E731
        self.deco_factory = deco_factory
        self._neighbours = neighbours or (lambda: read_neighbours(cfg.arp_path))
        self.lock = threading.RLock()          # AdGuard + database changes
        self._deco_lock = threading.Lock()     # one Deco login at a time; kept apart so a slow
                                               # router never holds up the filter or the web page
        self.status = SyncStatus()
        self._baseline_at: float | None = None
        self._deco_retry_after = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def deco_enabled(self) -> bool:
        return self.deco_factory is not None

    # ---- first run ---------------------------------------------------------
    def ensure_installed(self) -> None:
        """Run AdGuard Home's first-time setup if it hasn't been done yet."""
        if not self.agh.needs_install():
            return
        web = urlparse(self.cfg.agh_url)
        log.info("Running AdGuard Home first-time setup")
        self.agh.install(self.cfg.agh_user, self.cfg.agh_password,
                         web_ip=web.hostname or "127.0.0.1", web_port=web.port or 3000,
                         dns_ip="0.0.0.0", dns_port=self.cfg.agh_dns_port)
        for _ in range(30):  # AdGuard restarts its web server after setup
            time.sleep(1)
            try:
                self.agh.status()
                return
            except AdGuardError:
                continue
        raise AdGuardError("AdGuard Home didn't come back after first-time setup")

    # ---- baseline AdGuard settings -------------------------------------------
    def apply_baseline(self) -> list[str]:
        agh, warnings = self.agh, []
        agh.set_protection(True)
        agh.set_filtering(True, 24)

        status = agh.filtering_status()
        existing = {f["url"]: f for f in status.get("filters") or []}
        for name, url in FILTER_LISTS:
            current = existing.get(url)
            try:
                if current is None:
                    agh.add_filter_url(name, url)
                elif not current.get("enabled"):
                    agh.set_filter_url_enabled(url, current.get("name") or name, True)
            except AdGuardError as exc:
                log.warning("Couldn't add blocklist %s: %s", url, exc)
                warnings.append(f"The blocklist “{name}” isn't on yet, usually because the download "
                                "failed. Family Net tries again every 10 minutes.")

        rules = status.get("user_rules") or []
        merged = merge_managed_rules(rules)
        if merged != rules:
            agh.set_user_rules(merged)

        info = agh.dns_info()
        patch: dict = {}
        if info.get("ratelimit") != 0:
            patch["ratelimit"] = 0  # the default (20/s per /24) throttles a whole household
        if info.get("blocking_mode") != "nxdomain":
            patch["blocking_mode"] = "nxdomain"
        if not info.get("resolve_clients"):
            patch["resolve_clients"] = True
        gateway = default_gateway(self.cfg.route_path)
        if gateway and not info.get("local_ptr_upstreams"):
            patch["use_private_ptr_resolvers"] = True
            patch["local_ptr_upstreams"] = [gateway]  # lets AdGuard learn device names from the Deco
        if patch:
            try:
                agh.set_dns_config(patch)
            except AdGuardError as exc:
                if "local_ptr_upstreams" in patch:
                    patch.pop("local_ptr_upstreams")
                    patch.pop("use_private_ptr_resolvers")
                    if patch:
                        agh.set_dns_config(patch)
                    warnings.append(f"Couldn't use the router to look up device names ({exc})")
                else:
                    raise

        if not agh.parental_enabled():
            agh.set_parental(True)
        if not agh.safebrowsing_enabled():
            agh.set_safebrowsing(True)
        self.apply_unassigned_policy()
        return warnings

    def apply_unassigned_policy(self) -> None:
        """AdGuard's global settings = the rules for unassigned devices."""
        policy = self.db.unassigned_policy()
        rules = rules_for(policy.level, policy.blocked_services, policy.youtube_restricted,
                          self.agh.service_ids())
        if self.agh.safesearch() != rules.safe_search:
            self.agh.set_safesearch(rules.safe_search)
        current = sorted(self.agh.global_blocked_services().get("ids") or [])
        if current != rules.blocked_services:
            self.agh.set_global_blocked_services(rules.blocked_services)

    # ---- discovery -----------------------------------------------------------
    def discover(self) -> int:
        """Record devices seen on the network. Returns how many are new."""
        gateway = default_gateway(self.cfg.route_path)
        try:
            names = {c["ip"]: c["name"] for c in self.agh.clients()["auto_clients"]
                     if c.get("name") and c.get("source") in ("rDNS", "DHCP", "ARP", "etc/hosts")
                     and c["name"] != c.get("ip") and c["name"] != "localhost"}
        except AdGuardError:
            names = {}
        new = 0
        for ip, mac, active in self._neighbours():
            if ip.startswith("127."):
                continue
            is_gateway = ip == gateway
            created = self.db.record_sighting(
                mac, ip, seen=active,
                name=("Main Deco (router)" if is_gateway else names.get(ip)),
                name_source=("system" if is_gateway else "dns"),
                infrastructure=True if is_gateway else None,
            )
            new += int(created)
        return new

    # ---- people -> AdGuard clients -------------------------------------------
    def desired_clients(self) -> dict[int, dict]:
        available = self.agh.service_ids()
        desired = {}
        for person in self.db.people():
            devices = self.db.devices_of(person.id)
            ids = [owner_client_id(person.id)]
            ids += sorted({d.ip for d in devices if d.ip})
            ids += sorted({d.mac.lower() for d in devices})
            rules = rules_for(person.level, person.blocked_services, person.youtube_restricted, available)
            desired[person.id] = {
                "name": person.name,
                "ids": ids,
                "tags": [AGH_TAG[person.level]],
                "use_global_settings": False,
                "filtering_enabled": rules.filtering_enabled,
                "parental_enabled": rules.parental_enabled,
                "safebrowsing_enabled": rules.safebrowsing_enabled,
                "safe_search": rules.safe_search,
                "use_global_blocked_services": False,
                "blocked_services": rules.blocked_services,
                "blocked_services_schedule": {"time_zone": "Local"},
                "upstreams": [],
                "ignore_querylog": False,
                "ignore_statistics": False,
            }
        return desired

    @staticmethod
    def _same(current: dict, want: dict) -> bool:
        def ids(c):
            return {i.lower() for i in c.get("ids") or []}
        ss_cur = current.get("safe_search") or {}
        return (
            current.get("name") == want["name"]
            and ids(current) == ids(want)
            and sorted(current.get("tags") or []) == sorted(want["tags"])
            and all(bool(current.get(k)) == want[k] for k in (
                "use_global_settings", "filtering_enabled", "parental_enabled",
                "safebrowsing_enabled", "use_global_blocked_services"))
            and all(bool(ss_cur.get(k)) == v for k, v in want["safe_search"].items())
            and sorted(current.get("blocked_services") or []) == want["blocked_services"]
        )

    def reconcile_clients(self) -> list[str]:
        warnings = []
        desired = self.desired_clients()
        ours: dict[int, dict] = {}
        for client in self.agh.clients()["clients"]:
            for cid in client.get("ids") or []:
                m = OWNER_ID.match(cid)
                if m:
                    ours[int(m.group(1))] = client
                    break

        # Pass 1: delete removed people, and release IDs moving to someone else.
        for pid, client in list(ours.items()):
            want = desired.get(pid)
            if want is None:
                self.agh.delete_client(client["name"])
                del ours[pid]
                continue
            want_ids = {i.lower() for i in want["ids"]}
            keep = [i for i in client.get("ids") or [] if i.lower() in want_ids]
            if len(keep) < len(client.get("ids") or []):
                interim = dict(want, ids=keep or [owner_client_id(pid)])
                try:
                    self.agh.update_client(client["name"], interim)
                    ours[pid] = interim
                except AdGuardError as exc:
                    warnings.append(f"Couldn't update {want['name']} in AdGuard: {exc}")

        # Pass 2: add new people and update changed ones.
        for pid, want in desired.items():
            current = ours.get(pid)
            try:
                if current is None:
                    self.agh.add_client(want)
                elif not self._same(current, want):
                    self.agh.update_client(current["name"], want)
            except AdGuardError as exc:
                warnings.append(f"Couldn't update {want['name']} in AdGuard: {exc}")
        return warnings

    # ---- pausing ---------------------------------------------------------------
    def paused_ips(self) -> set[str]:
        ips: set[str] = set()
        for person in self.db.people():
            if person.paused:
                ips |= {d.ip for d in self.db.devices_of(person.id) if d.ip}
        if self.db.unassigned_policy().paused:
            ips |= {d.ip for d in self.db.devices()
                    if d.person_id is None and not d.infrastructure and d.ip}
        return ips

    def reconcile_pauses(self) -> None:
        desired = self.paused_ips()
        managed = set(self.db.get_kv("agh_paused_ips", []))
        access = self.agh.access_list()
        current = set(access["disallowed_clients"])
        new = (current - managed) | desired
        if new != current:
            access["disallowed_clients"] = sorted(new)
            access["allowed_clients"] = [c for c in access["allowed_clients"] if c not in desired]
            self.agh.set_access_list(access)
        self.db.set_kv("agh_paused_ips", sorted(desired))

    def deco_wanted_blocks(self) -> dict[str, str]:
        """{MAC: name} of devices that should be blocked at the router."""
        nodes = set(self.db.get_kv("deco_node_macs", []))
        wanted = {}
        for person in self.db.people():
            if person.paused:
                for device in self.db.devices_of(person.id):
                    if not device.infrastructure and device.mac not in nodes:
                        wanted[device.mac] = f"{device.label} ({person.name})"
        return wanted

    def _remember_nodes(self, nodes: set[str]) -> None:
        self.db.set_kv("deco_node_macs", sorted(nodes))
        for mac in nodes:
            if self.db.device(mac):
                self.db.record_sighting(mac, None, seen=False, infrastructure=True)

    def reconcile_deco(self, force: bool = False) -> None:
        if not self.deco_enabled or not self.cfg.deco_block_on_pause:
            return
        wanted = self.deco_wanted_blocks()
        managed = set(self.db.get_kv("deco_blocked_macs", []))
        if set(wanted) == managed and not force:
            return
        if not force and time.time() < self._deco_retry_after:
            return
        try:
            with self.deco_factory() as deco:
                nodes = deco.node_macs()
                self._remember_nodes(nodes)
                wanted = {mac: name for mac, name in wanted.items() if mac not in nodes}
                current = deco.blocked_macs()
                to_block = [(mac, name) for mac, name in wanted.items() if mac not in current]
                to_unblock = sorted(mac for mac in managed - set(wanted) if mac in current)
                deco.unblock(to_unblock)
                deco.block(to_block)
                after = deco.blocked_macs()
            missing = [wanted[m] for m in wanted if m not in after]
            still = [m for m in to_unblock if m in after]
            # Remember what we actually blocked, plus anything we failed to unblock,
            # so the next attempt retries both.
            self.db.set_kv("deco_blocked_macs", sorted((set(wanted) & after) | set(still)))
            self.status.deco_when = time.time()
            if missing or still:
                parts = []
                if missing:
                    parts.append("didn't block " + ", ".join(missing))
                if still:
                    parts.append(f"didn't unblock {len(still)} device(s)")
                self.status.deco_error = "The Deco " + " and ".join(parts) + ". Pausing still works through the DNS filter."
                self._deco_retry_after = time.time() + DECO_RETRY_SECONDS
            else:
                self.status.deco_error = None
                self.status.deco_message = (f"Router updated: {len(to_block)} blocked, {len(to_unblock)} unblocked."
                                            if (to_block or to_unblock) else "Router already up to date.")
        except DecoError as exc:
            self.status.deco_error = str(exc)
            self.status.deco_when = time.time()
            self._deco_retry_after = time.time() + DECO_RETRY_SECONDS
            log.warning("Deco update failed: %s", exc)

    # ---- the sync loop ----------------------------------------------------------
    def sync_deco(self, force: bool = False) -> None:
        with self._deco_lock:
            self.reconcile_deco(force=force)

    def sync(self, *, baseline: bool | None = None, deco: bool = True, deco_force: bool = False) -> SyncStatus:
        self._sync_adguard(baseline)
        if deco:
            self.sync_deco(force=deco_force)
        return self.status

    def _sync_adguard(self, baseline: bool | None) -> None:
        with self.lock:
            warnings: list[str] = []
            try:
                self.ensure_installed()
                due = self._baseline_at is None or time.time() - self._baseline_at > BASELINE_EVERY_SECONDS
                if baseline or (baseline is None and due):
                    self.status.baseline_warnings = self.apply_baseline()
                    self._baseline_at = time.time()
                    if self.status.baseline_warnings:
                        # Something didn't apply (often a blocklist download): retry in 10 minutes.
                        self._baseline_at -= BASELINE_EVERY_SECONDS - 600
                self.discover()
                warnings += self.reconcile_clients()
                self.reconcile_pauses()
                self.status.last_error = None
                try:
                    self.ingest_activity()
                except Exception:  # only clues for the Devices page: never fail a sync over it
                    log.warning("Couldn't read the query log for device clues", exc_info=True)
            except AdGuardError as exc:
                self.status.last_error = str(exc)
                self._baseline_at = None
                log.warning("Sync failed: %s", exc)
            except Exception as exc:  # keep the loop alive whatever happens
                self.status.last_error = f"Unexpected error: {exc}"
                self._baseline_at = None
                log.exception("Sync failed")
            self.status.warnings = self.status.baseline_warnings + warnings
            self.status.last_sync = time.time()

    def start(self) -> None:
        def loop():
            while not self._stop.is_set():
                self.sync()
                self._stop.wait(self.cfg.sync_seconds)
        self._thread = threading.Thread(target=loop, name="familynet-sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # ---- Deco helpers for the web UI ---------------------------------------------
    def import_from_deco(self) -> str:
        if not self.deco_enabled:
            raise DecoError("The Deco isn't set up. Add DECO_HOST and DECO_PASSWORD to .env.")
        with self._deco_lock, self.deco_factory() as deco:
            nodes = deco.node_macs()
            clients = deco.clients()
        new = 0
        for c in clients:
            new += int(self.db.record_sighting(
                c.mac, c.ip if c.online else None, seen=c.online, name=c.name, name_source="deco",
                infrastructure=True if c.mac in nodes else None))
        self._remember_nodes(nodes)
        return f"Got {len(clients)} devices from the Deco ({new} new)."

    def deco_test(self) -> str:
        """A read-only check of the Deco connection."""
        if not self.deco_enabled:
            raise DecoError("The Deco isn't set up. Add DECO_HOST and DECO_PASSWORD to .env.")
        with self._deco_lock, self.deco_factory() as deco:
            nodes = deco.node_macs()
            clients = deco.clients()
            blocked = deco.blocked_macs()
        online = sum(1 for c in clients if c.online)
        return (f"Connected. {len(nodes)} Deco unit(s), {len(clients)} known devices ({online} online), "
                f"{len(blocked)} on the router's block list.")

    # ---- device clues ----------------------------------------------------------------
    def ingest_activity(self, max_pages: int = 5, first_run_pages: int = 10) -> int:
        """Tally what each device looked up since last time. Returns how many queries counted.

        The query log comes newest first, so read until reaching the newest
        entry handled last time. A small first page keeps the usual
        once-a-minute check cheap on a Raspberry Pi.
        """
        cursor_raw = self.db.get_kv("activity_cursor")
        cursor = _parse_time(cursor_raw) if cursor_raw else None
        ip_to_mac = {d.ip: d.mac for d in self.db.devices() if d.ip}
        counts: dict[str, dict[tuple[str, str], int]] = {}
        newest, newest_raw, counted = None, None, 0
        older_than, limit = None, 200
        for _ in range(max_pages if cursor else first_run_pages):
            params = {"limit": limit}
            if older_than:
                params["older_than"] = older_than
            page = self.agh._call("GET", "querylog", params=params) or {}
            entries = page.get("data") or []
            reached_cursor = False
            for e in entries:
                t = _parse_time(e.get("time", ""))
                if t is None:
                    continue
                if cursor and t <= cursor:
                    reached_cursor = True
                    break
                if newest is None or t > newest:
                    newest, newest_raw = t, e["time"]
                mac = ip_to_mac.get(e.get("client", ""))
                if not mac or e.get("reason") in ACTIVITY_SKIP_REASONS:
                    continue
                guess, use = classify((e.get("question") or {}).get("name", ""))
                tally = counts.setdefault(mac, {})
                if guess:
                    tally[("hint", guess)] = tally.get(("hint", guess), 0) + 1
                if use:
                    tally[("use", use)] = tally.get(("use", use), 0) + 1
                counted += 1
            if reached_cursor or not entries or not page.get("oldest"):
                break
            older_than, limit = page["oldest"], 1000
        if counts:
            self.db.add_activity(counts)
        if newest_raw:
            self.db.set_kv("activity_cursor", newest_raw)
        return counted

    # ---- reports -------------------------------------------------------------------
    def recent_client_ips(self, minutes: int = 30, max_pages: int = 20) -> dict[str, int]:
        """{client IP: number of DNS queries} over the last few minutes."""
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        counts: dict[str, int] = {}
        older_than = None
        for _ in range(max_pages):
            params = {"limit": 1000}
            if older_than:
                params["older_than"] = older_than
            page = self.agh._call("GET", "querylog", params=params) or {}
            entries = page.get("data") or []
            if not entries:
                break
            for e in entries:
                t = _parse_time(e.get("time", ""))
                if t and t >= cutoff:
                    counts[e.get("client", "")] = counts.get(e.get("client", ""), 0) + 1
            last = _parse_time(entries[-1].get("time", ""))
            if not last or last < cutoff or not page.get("oldest"):
                break
            older_than = page["oldest"]
        return counts

    def network_check(self) -> dict:
        """Compare the devices the Deco says are online with who's using the filter."""
        if not self.deco_enabled:
            raise DecoError("This check needs the Deco connection (DECO_HOST and DECO_PASSWORD in .env).")
        with self._deco_lock, self.deco_factory() as deco:
            nodes = deco.node_macs()
            clients = deco.clients()
        self._remember_nodes(nodes)
        active = self.recent_client_ips(minutes=60)
        owners = {p.id: p.name for p in self.db.people()}
        rows = []
        for c in clients:
            if not c.online or c.mac in nodes:
                continue
            device = self.db.device(c.mac)
            rows.append({
                "name": (device.label if device and device.name else c.name) or c.mac,
                "mac": c.mac,
                "ip": c.ip,
                "owner": owners.get(device.person_id) if device and device.person_id else None,
                "queries": active.get(c.ip or "", 0),
            })
        rows.sort(key=lambda r: (r["queries"] > 0, r["owner"] is None, r["name"].lower()))
        return {"rows": rows, "skipping": [r for r in rows if r["queries"] == 0]}

    def blocked_for(self, person: Person, limit: int = 40) -> list[dict]:
        ips = {d.ip for d in self.db.devices_of(person.id) if d.ip}
        out = []
        for e in self.agh.querylog(limit=1000, reasons=BLOCKED_REASONS):
            info = e.get("client_info") or {}
            if e.get("client") in ips or info.get("name") == person.name:
                out.append(e)
                if len(out) >= limit:
                    break
        return out

    def check_site(self, domain: str, client: str | None) -> dict:
        return self.agh.check_host(domain, client)
