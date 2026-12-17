"""TP-Link Deco connector (optional).

Uses the Deco's local web API through the `tplinkrouterc6u` library. TP-Link
does not document this API. Two things to know:

* It needs the Deco *owner* password (the TP-Link ID that set up the mesh).
* The Deco allows one admin session at a time, so each login here can sign the
  Deco phone app out. That's why this module logs in only when something has to
  change, and logs out straight after.

Calls used:
* admin/client?form=client_list  - devices the mesh knows about (read)
* admin/device?form=device_list  - the Deco units themselves (read)
* admin/client?form=black_list   - the mesh-wide "blocked clients" list
                                   (list / block / unblock)
"""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import dataclass

from .db import normalize_mac

log = logging.getLogger(__name__)


class DecoError(Exception):
    pass


@dataclass
class DecoClient:
    mac: str
    ip: str | None
    name: str | None
    online: bool


def _deco_mac(mac: str) -> str:
    """Deco wants AA-BB-CC-DD-EE-FF."""
    return normalize_mac(mac).replace(":", "-")


def _decode_name(value: str | None) -> str | None:
    if not value:
        return None
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
        return decoded if decoded.isprintable() else value
    except Exception:
        return value


class Deco:
    """Use as a context manager: `with Deco(...) as deco: ...`."""

    def __init__(self, host: str, password: str, verify_ssl: bool = False, timeout: int = 30):
        self.host = host
        self.password = password
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self._router = None

    def __enter__(self) -> "Deco":
        try:
            from tplinkrouterc6u import TPLinkDecoClient
        except ImportError as exc:  # pragma: no cover - dependency is in requirements.txt
            raise DecoError("the tplinkrouterc6u package is not installed") from exc
        router = TPLinkDecoClient(self.host, self.password, verify_ssl=self.verify_ssl, timeout=self.timeout)
        try:
            router.authorize()
        except Exception as exc:
            raise DecoError(
                f"couldn't log in to the Deco at {self.host}: {exc}. "
                "Check DECO_HOST and that DECO_PASSWORD is the owner's password."
            ) from exc
        self._router = router
        return self

    def __exit__(self, *exc) -> None:
        if self._router is not None:
            try:
                self._router.logout()
            except Exception:  # logging out is best-effort
                log.debug("Deco logout failed", exc_info=True)
            self._router = None

    def _request(self, path: str, payload: dict) -> dict:
        if self._router is None:
            raise DecoError("not logged in")
        try:
            result = self._router.request(path, json.dumps(payload))
        except Exception as exc:
            raise DecoError(f"Deco request {path} failed: {exc}") from exc
        return result or {}

    # ---- reads -------------------------------------------------------------
    def clients(self) -> list[DecoClient]:
        data = self._request("admin/client?form=client_list",
                             {"operation": "read", "params": {"device_mac": "default"}})
        out = []
        for item in data.get("client_list") or []:
            try:
                mac = normalize_mac(item.get("mac", ""))
            except ValueError:
                continue
            ip = item.get("ip") or None
            if ip in ("0.0.0.0", "UNKNOWN"):
                ip = None
            out.append(DecoClient(mac=mac, ip=ip, name=_decode_name(item.get("name")),
                                  online=bool(item.get("online"))))
        return out

    def node_macs(self) -> set[str]:
        """MAC addresses of the Deco units. These are never blocked."""
        data = self._request("admin/device?form=device_list", {"operation": "read"})
        macs = set()
        for item in data.get("device_list") or []:
            try:
                macs.add(normalize_mac(item.get("mac", "")))
            except ValueError:
                pass
        return macs

    def blocked_macs(self) -> set[str]:
        data = self._request("admin/client?form=black_list", {"operation": "list"})
        entries = data.get("client_list") or []
        if isinstance(entries, dict):  # the firmware sends {} when the list is empty
            entries = list(entries.values())
        macs = set()
        for item in entries:
            raw = item.get("mac") if isinstance(item, dict) else item
            try:
                macs.add(normalize_mac(str(raw)))
            except ValueError:
                pass
        return macs

    # ---- writes ------------------------------------------------------------
    def block(self, devices: list[tuple[str, str]]) -> None:
        """Block (mac, name) pairs at the router."""
        if not devices:
            return
        self._request("admin/client?form=black_list", {
            "operation": "block",
            "params": {"client_list": [
                {"mac": _deco_mac(mac),
                 "name": base64.b64encode((name or "device").encode("utf-8")).decode("ascii"),
                 "client_type": "other"}
                for mac, name in devices
            ]},
        })

    def unblock(self, macs: list[str]) -> None:
        if not macs:
            return
        self._request("admin/client?form=black_list", {
            "operation": "unblock",
            "params": {"client_list": [_deco_mac(mac) for mac in macs]},
        })
