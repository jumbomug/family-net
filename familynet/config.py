"""Settings, read from environment variables (see .env.example)."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


class ConfigError(Exception):
    pass


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Config:
    data_dir: Path
    admin_password: str
    agh_url: str
    agh_user: str
    agh_password: str
    agh_dns_port: int
    deco_host: str | None
    deco_password: str | None
    deco_verify_ssl: bool
    deco_block_on_pause: bool
    arp_path: str
    route_path: str
    sync_seconds: int
    listen_host: str
    listen_port: int

    @property
    def deco_enabled(self) -> bool:
        return bool(self.deco_host and self.deco_password)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "familynet.db"

    def secret_key(self) -> str:
        """Session-signing key, created once and kept in the data folder."""
        path = self.data_dir / "secret_key"
        if path.exists():
            return path.read_text().strip()
        key = secrets.token_hex(32)
        path.write_text(key)
        path.chmod(0o600)
        return key

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Config":
        env = dict(os.environ if env is None else env)

        def required(name: str, min_len: int = 1) -> str:
            value = env.get(name, "").strip()
            if len(value) < min_len:
                if not value:
                    raise ConfigError(f"{name} is not set. Copy .env.example to .env and fill it in.")
                raise ConfigError(f"{name} must be at least {min_len} characters long.")
            return value

        data_dir = Path(env.get("FN_DATA_DIR", "/data"))
        data_dir.mkdir(parents=True, exist_ok=True)

        deco_host = env.get("DECO_HOST", "").strip() or None
        deco_password = env.get("DECO_PASSWORD", "").strip() or None

        return cls(
            data_dir=data_dir,
            admin_password=required("FN_ADMIN_PASSWORD", 8),
            agh_url=env.get("AGH_URL", "http://127.0.0.1:3000").rstrip("/"),
            agh_user=env.get("AGH_USER", "familynet").strip() or "familynet",
            agh_password=required("AGH_PASSWORD", 12),
            agh_dns_port=int(env.get("AGH_DNS_PORT", "53")),
            deco_host=deco_host,
            deco_password=deco_password,
            deco_verify_ssl=_bool(env.get("DECO_VERIFY_SSL"), False),
            deco_block_on_pause=_bool(env.get("DECO_BLOCK_ON_PAUSE"), True),
            arp_path=env.get("FN_ARP_PATH", "/proc/net/arp"),
            route_path=env.get("FN_ROUTE_PATH", "/proc/net/route"),
            sync_seconds=max(15, int(env.get("FN_SYNC_SECONDS", "60"))),
            listen_host=env.get("FN_LISTEN_HOST", "0.0.0.0"),
            listen_port=int(env.get("FN_LISTEN_PORT", "8080")),
        )
