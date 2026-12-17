"""Entry point.

    python -m familynet            # run the web app and the sync loop
    python -m familynet sync       # sync once and print the result
    python -m familynet deco-test  # read-only check of the Deco connection
"""

from __future__ import annotations

import logging
import sys

from .adguard import AdGuard
from .config import Config, ConfigError
from .db import DB
from .deco import DecoError
from .engine import Engine


def build() -> Engine:
    cfg = Config.from_env()
    db = DB(cfg.db_path)
    agh = AdGuard(cfg.agh_url, cfg.agh_user, cfg.agh_password)
    return Engine(cfg, db, agh)


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    command = argv[0] if argv else "serve"
    try:
        engine = build()
    except ConfigError as exc:
        print(f"Configuration problem: {exc}", file=sys.stderr)
        return 2

    if command == "deco-test":
        try:
            print(engine.deco_test())
            return 0
        except DecoError as exc:
            print(f"Deco check failed: {exc}", file=sys.stderr)
            return 1

    if command == "sync":
        status = engine.sync(baseline=True)
        for warning in status.warnings:
            print("warning:", warning)
        if status.deco_error:
            print("deco:", status.deco_error)
        if status.last_error:
            print("error:", status.last_error, file=sys.stderr)
            return 1
        print("Sync OK")
        return 0

    if command == "serve":
        from waitress import serve

        from .web import create_app

        app = create_app(engine)
        engine.start()
        logging.getLogger(__name__).info(
            "Family Net is running on http://%s:%s", engine.cfg.listen_host, engine.cfg.listen_port)
        serve(app, host=engine.cfg.listen_host, port=engine.cfg.listen_port, threads=8)
        return 0

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
