"""Test fixtures.

Integration tests run a real AdGuard Home binary. Point AGH_BIN at one
(download from https://github.com/AdguardTeam/AdGuardHome/releases), or those
tests are skipped.
"""

from __future__ import annotations

import os
import socket
import subprocess
import time
from pathlib import Path

import pytest
import requests

from familynet.adguard import AdGuard
from familynet.config import Config
from familynet.db import DB, normalize_mac
from familynet.deco import DecoClient, DecoError
from familynet.engine import Engine

AGH_PASSWORD = "Test-Only-Passw0rd!"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def agh_server(tmp_path):
    binary = os.environ.get("AGH_BIN")
    if not binary or not Path(binary).exists():
        pytest.skip("set AGH_BIN to an AdGuard Home binary to run integration tests")
    web_port, dns_port = free_port(), free_port()
    work = tmp_path / "agh-work"
    work.mkdir(mode=0o700)
    proc = subprocess.Popen(
        [binary, "--no-check-update", "--no-permcheck", "-c", str(tmp_path / "AdGuardHome.yaml"),
         "-w", str(work), "--web-addr", f"127.0.0.1:{web_port}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{web_port}"
    for _ in range(50):
        try:
            requests.get(url + "/control/status", timeout=1, allow_redirects=False)
            break
        except requests.RequestException:
            time.sleep(0.1)
    yield {"url": url, "dns_port": dns_port}
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


class FakeNetwork:
    """Stands in for the ARP table."""

    def __init__(self):
        self.table: dict[str, str] = {}

    def add(self, ip: str, mac: str):
        self.table[ip] = normalize_mac(mac)

    def __call__(self):
        return [(ip, mac, True) for ip, mac in self.table.items()]


class FakeDeco:
    """In-memory Deco with the same interface as familynet.deco.Deco."""

    def __init__(self):
        self.nodes = {normalize_mac("AA:00:00:00:00:01")}
        self.blocked: dict[str, str] = {}
        self.clients_list: list[DecoClient] = []
        self.logins = 0
        self.fail = False
        self.ignore_blocks = False

    def __call__(self):
        return self

    def __enter__(self):
        if self.fail:
            raise DecoError("simulated login failure")
        self.logins += 1
        return self

    def __exit__(self, *exc):
        return None

    def node_macs(self):
        return set(self.nodes)

    def clients(self):
        return list(self.clients_list)

    def blocked_macs(self):
        return set(self.blocked)

    def block(self, devices):
        if self.ignore_blocks:
            return
        for mac, name in devices:
            self.blocked[normalize_mac(mac)] = name

    def unblock(self, macs):
        for mac in macs:
            self.blocked.pop(normalize_mac(mac), None)


def make_config(tmp_path, agh_url="http://127.0.0.1:9", dns_port=53, deco=False) -> Config:
    route = tmp_path / "route"
    route.write_text(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0144A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"  # gateway 192.168.68.1
    )
    env = {
        "FN_DATA_DIR": str(tmp_path / "data"),
        "FN_ADMIN_PASSWORD": "parent-password",
        "AGH_URL": agh_url,
        "AGH_USER": "familynet",
        "AGH_PASSWORD": AGH_PASSWORD,
        "AGH_DNS_PORT": str(dns_port),
        "FN_ARP_PATH": str(tmp_path / "arp-unused"),
        "FN_ROUTE_PATH": str(route),
    }
    if deco:
        env.update({"DECO_HOST": "192.168.68.1", "DECO_PASSWORD": "owner-password"})
    return Config.from_env(env)


@pytest.fixture
def stack(tmp_path, agh_server):
    """A real AdGuard Home + Engine wired to a fake network and fake Deco."""
    cfg = make_config(tmp_path, agh_server["url"], agh_server["dns_port"], deco=True)
    db = DB(cfg.db_path)
    agh = AdGuard(cfg.agh_url, cfg.agh_user, cfg.agh_password)
    net, deco = FakeNetwork(), FakeDeco()
    engine = Engine(cfg, db, agh, deco_factory=deco, neighbours=net)
    yield {"cfg": cfg, "db": db, "agh": agh, "net": net, "deco": deco, "engine": engine}
    db.close()


@pytest.fixture
def no_cloud_lookups(monkeypatch):
    """Turn off AdGuard's online safe-browsing/adult-site lookups.

    Those call AdGuard's cloud service, which test sandboxes usually can't
    reach; with them on, every check of an *allowed* site errors out. Rules,
    blocklists and blocked services are all still tested for real.
    """
    import familynet.engine as engine_module

    real = engine_module.rules_for

    def offline_rules(*args, **kwargs):
        rules = real(*args, **kwargs)
        rules.parental_enabled = False
        rules.safebrowsing_enabled = False
        return rules

    monkeypatch.setattr(engine_module, "rules_for", offline_rules)
    monkeypatch.setattr(AdGuard, "parental_enabled", lambda self: True)
    monkeypatch.setattr(AdGuard, "safebrowsing_enabled", lambda self: True)
