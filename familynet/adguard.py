"""Small client for the AdGuard Home HTTP API (/control/...)."""

from __future__ import annotations

from typing import Any

import requests


class AdGuardError(Exception):
    pass


class AdGuard:
    def __init__(self, url: str, user: str, password: str, timeout: float = 15.0):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self._session = requests.Session()
        self._session.auth = (user, password)
        # AdGuard Home is on this machine; never send its traffic through a proxy.
        self._session.trust_env = False
        self._services_cache: dict[str, Any] | None = None

    # ---- plumbing --------------------------------------------------------
    def _call(self, method: str, path: str, *, json: Any = None, params: Any = None,
              allow_redirects: bool = False) -> Any:
        try:
            resp = self._session.request(method, f"{self.url}/control/{path}", json=json, params=params,
                                         timeout=self.timeout, allow_redirects=allow_redirects)
        except requests.RequestException as exc:
            raise AdGuardError(f"can't reach AdGuard Home at {self.url}: {exc}") from exc
        if resp.status_code == 401 or resp.status_code == 403:
            raise AdGuardError("AdGuard Home rejected the username/password (check AGH_USER / AGH_PASSWORD)")
        if resp.status_code >= 300:
            raise AdGuardError(f"AdGuard Home {method} {path} failed ({resp.status_code}): {resp.text.strip()[:300]}")
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            return resp.text

    # ---- setup -----------------------------------------------------------
    def needs_install(self) -> bool:
        """True while AdGuard Home is still waiting for its first-run setup."""
        try:
            resp = self._session.get(f"{self.url}/control/status", timeout=self.timeout, allow_redirects=False)
        except requests.RequestException as exc:
            raise AdGuardError(f"can't reach AdGuard Home at {self.url}: {exc}") from exc
        return resp.status_code in (301, 302, 307, 308) and "install" in resp.headers.get("Location", "")

    def install(self, user: str, password: str, web_ip: str, web_port: int, dns_ip: str, dns_port: int) -> None:
        self._call("POST", "install/configure", json={
            "web": {"ip": web_ip, "port": web_port},
            "dns": {"ip": dns_ip, "port": dns_port},
            "username": user,
            "password": password,
        })

    def status(self) -> dict:
        return self._call("GET", "status")

    # ---- DNS / protection ------------------------------------------------
    def dns_info(self) -> dict:
        return self._call("GET", "dns_info")

    def set_dns_config(self, config: dict) -> None:
        self._call("POST", "dns_config", json=config)

    def set_protection(self, enabled: bool) -> None:
        self._call("POST", "protection", json={"enabled": enabled})

    def set_parental(self, enabled: bool) -> None:
        self._call("PUT", "parental", json={"enabled": enabled})

    def parental_enabled(self) -> bool:
        return bool(self._call("GET", "parental/status").get("enabled"))

    def set_safebrowsing(self, enabled: bool) -> None:
        self._call("PUT", "safebrowsing", json={"enabled": enabled})

    def safebrowsing_enabled(self) -> bool:
        return bool(self._call("GET", "safebrowsing/status").get("enabled"))

    def safesearch(self) -> dict:
        return self._call("GET", "safesearch/status")

    def set_safesearch(self, config: dict) -> None:
        self._call("PUT", "safesearch/settings", json=config)

    # ---- filter lists & rules -------------------------------------------
    def filtering_status(self) -> dict:
        return self._call("GET", "filtering/status")

    def set_filtering(self, enabled: bool, interval_hours: int = 24) -> None:
        self._call("POST", "filtering/config", json={"enabled": enabled, "interval": interval_hours})

    def add_filter_url(self, name: str, url: str) -> None:
        self._call("POST", "filtering/add_url", json={"name": name, "url": url, "whitelist": False})

    def set_filter_url_enabled(self, url: str, name: str, enabled: bool) -> None:
        self._call("POST", "filtering/set_url", json={
            "url": url, "whitelist": False, "data": {"name": name, "url": url, "enabled": enabled}})

    def set_user_rules(self, rules: list[str]) -> None:
        self._call("POST", "filtering/set_rules", json={"rules": rules})

    def check_host(self, name: str, client: str | None = None) -> dict:
        params = {"name": name}
        if client:
            params["client"] = client
        return self._call("GET", "filtering/check_host", params=params)

    # ---- blocked services -----------------------------------------------
    def all_services(self, refresh: bool = False) -> dict:
        if self._services_cache is None or refresh:
            self._services_cache = self._call("GET", "blocked_services/all")
        return self._services_cache

    def service_ids(self) -> set[str]:
        return {s["id"] for s in self.all_services()["blocked_services"]}

    def global_blocked_services(self) -> dict:
        return self._call("GET", "blocked_services/get")

    def set_global_blocked_services(self, ids: list[str]) -> None:
        self._call("PUT", "blocked_services/update", json={"ids": ids, "schedule": {"time_zone": "Local"}})

    # ---- clients ---------------------------------------------------------
    def clients(self) -> dict:
        data = self._call("GET", "clients") or {}
        data["clients"] = data.get("clients") or []
        data["auto_clients"] = data.get("auto_clients") or []
        return data

    def add_client(self, client: dict) -> None:
        self._call("POST", "clients/add", json=client)

    def update_client(self, name: str, client: dict) -> None:
        self._call("POST", "clients/update", json={"name": name, "data": client})

    def delete_client(self, name: str) -> None:
        self._call("POST", "clients/delete", json={"name": name})

    # ---- access list (used for pausing) ---------------------------------
    def access_list(self) -> dict:
        data = self._call("GET", "access/list") or {}
        for key in ("allowed_clients", "disallowed_clients", "blocked_hosts"):
            data[key] = data.get(key) or []
        return data

    def set_access_list(self, data: dict) -> None:
        self._call("POST", "access/set", json=data)

    # ---- query log -------------------------------------------------------
    def querylog(self, limit: int = 500, search: str | None = None, reasons: list[str] | None = None) -> list[dict]:
        params: list[tuple[str, Any]] = [("limit", limit)]
        if search:
            params.append(("search", search))
        for reason in reasons or []:
            params.append(("reason", reason))
        return (self._call("GET", "querylog", params=params) or {}).get("data") or []
