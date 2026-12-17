"""Find devices on the home network without needing the router.

Every device that uses this box for DNS has to talk to it directly, so the
kernel's ARP table (/proc/net/arp) lists its IP and MAC address.
"""

from __future__ import annotations

import socket
import struct

from .db import normalize_mac


def read_arp(path: str = "/proc/net/arp") -> dict[str, str]:
    """Return {ip: MAC} for complete IPv4 neighbour entries."""
    table: dict[str, str] = {}
    try:
        with open(path) as fh:
            lines = fh.read().splitlines()[1:]
    except OSError:
        return table
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, _hwtype, flags, mac = parts[:4]
        try:
            complete = int(flags, 16) & 0x2
        except ValueError:
            continue
        if not complete or mac == "00:00:00:00:00:00":
            continue
        try:
            table[ip] = normalize_mac(mac)
        except ValueError:
            continue
    return table


def default_gateway(path: str = "/proc/net/route") -> str | None:
    """IPv4 default gateway (the main Deco), read from /proc/net/route."""
    try:
        with open(path) as fh:
            lines = fh.read().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "00000000":
            try:
                return socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
            except (ValueError, struct.error):
                return None
    return None
