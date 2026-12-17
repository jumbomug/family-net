"""The web control panel (Flask)."""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for

from .adguard import AdGuardError
from .clues import describe
from .db import DB, LEVELS, normalize_mac
from .deco import DecoError
from .engine import FILTER_LISTS, Engine, owner_client_id
from .policy import CHILD_DEFAULT_SERVICES, LEVEL_INFO, PROTECTED_BASELINE_SERVICES, default_services_for

GROUP_TITLES = {
    "social_network": "Social media", "messenger": "Chat & messaging", "streaming": "Video & music",
    "gaming": "Games", "dating": "Dating", "gambling": "Gambling", "ai": "AI chatbots",
    "shopping": "Shopping", "hosting": "Photo & file sharing", "privacy": "Privacy tools",
    "software": "App stores & software", "cdn": "Other",
}
GROUP_ORDER = list(GROUP_TITLES)

REASON_TEXT = {
    "FilteredBlackList": "Blocked by a blocklist",
    "FilteredParental": "Blocked: adult content",
    "FilteredBlockedService": "Blocked app or site",
    "FilteredSafeBrowsing": "Blocked: malware or phishing",
    "FilteredInvalid": "Blocked: invalid request",
    "FilteredSafeSearch": "Allowed, with SafeSearch / Restricted Mode forced",
    "Rewrite": "Allowed (redirected)",
    "RewriteEtcHosts": "Allowed (redirected)",
    "RewriteRule": "Allowed (redirected)",
    "NotFilteredNotFound": "Allowed",
    "NotFilteredWhiteList": "Allowed (on an allow list)",
    "NotFilteredError": "Allowed (the filter couldn't check it)",
}

ONLINE_WINDOW = timedelta(minutes=10)


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def ago(ts) -> str:
    if isinstance(ts, (int, float)):
        dt = datetime.fromtimestamp(ts, timezone.utc)
    else:
        dt = _parse(ts)
    if dt is None:
        return "never"
    secs = (datetime.now(timezone.utc) - dt).total_seconds()
    if secs < 60:
        return "just now"
    if secs < 3600:
        return f"{int(secs // 60)} min ago"
    if secs < 86400:
        return f"{int(secs // 3600)} h ago"
    days = int(secs // 86400)
    return "yesterday" if days == 1 else f"{days} days ago"


def is_online(device) -> bool:
    dt = _parse(device.last_seen)
    return bool(dt and datetime.now(timezone.utc) - dt < ONLINE_WINDOW)


def clean_domain(text: str) -> str:
    text = (text or "").strip().lower()
    if "://" not in text:
        text = "http://" + text
    host = urlparse(text).hostname or ""
    return host.strip(".")


def create_app(engine: Engine) -> Flask:
    cfg, db = engine.cfg, engine.db
    app = Flask(__name__)
    app.secret_key = cfg.secret_key()
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    )
    app.jinja_env.filters["ago"] = ago
    app.jinja_env.globals.update(
        LEVEL_INFO=LEVEL_INFO, LEVELS=LEVELS, is_online=is_online, REASON_TEXT=REASON_TEXT,
        deco_enabled=engine.deco_enabled,
    )

    failures: dict[str, tuple[int, float]] = {}
    failures_lock = threading.Lock()

    # ---- helpers ------------------------------------------------------------
    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    def services_catalog():
        """Services grouped for the checkbox lists, or None if AdGuard is unreachable."""
        try:
            data = engine.agh.all_services()
        except AdGuardError:
            return None
        groups: dict[str, list] = {}
        for svc in data["blocked_services"]:
            groups.setdefault(svc.get("group_id") or "cdn", []).append(svc)
        ordered = sorted(groups.items(), key=lambda kv: GROUP_ORDER.index(kv[0]) if kv[0] in GROUP_ORDER else 99)
        return [(gid, GROUP_TITLES.get(gid, gid.replace("_", " ").title()),
                 sorted(items, key=lambda s: s["name"].lower())) for gid, items in ordered]

    def apply_now(deco: bool = True):
        """Push changes to AdGuard right away; update the Deco in the background."""
        engine.sync(baseline=False, deco=False)
        if engine.status.last_error:
            flash(f"Saved, but the filter couldn't be updated yet: {engine.status.last_error}", "error")
        if deco and engine.deco_enabled and cfg.deco_block_on_pause:
            threading.Thread(target=engine.sync_deco, daemon=True).start()

    def get_person(pid: int):
        person = db.person(pid)
        if person is None:
            abort(404)
        return person

    # ---- auth & CSRF ------------------------------------------------------------
    @app.before_request
    def guard():
        if request.endpoint in ("static", "login", "healthz"):
            return None
        if not session.get("auth"):
            return redirect(url_for("login", next=request.path))
        if request.method == "POST":
            sent = request.form.get("csrf", "")
            if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
                abort(400, "This form expired. Go back, reload the page and try again.")
        return None

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            who = request.remote_addr or "?"
            with failures_lock:
                count, locked_until = failures.get(who, (0, 0.0))
            if time.time() < locked_until:
                wait = int(locked_until - time.time()) + 1
                error = f"Too many wrong passwords. Try again in {wait} seconds."
            elif hmac.compare_digest(request.form.get("password", "").encode(), cfg.admin_password.encode()):
                with failures_lock:
                    failures.pop(who, None)
                session.clear()
                session.permanent = True
                session["auth"] = True
                nxt = request.args.get("next", "/")
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
            else:
                count += 1
                lock = 0.0 if count < 5 else min(60 * 2 ** (count - 5), 900)
                with failures_lock:
                    failures[who] = (count, time.time() + lock)
                time.sleep(1)
                error = "That password isn't right."
        return render_template("login.html", error=error)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/healthz")
    def healthz():
        return {"ok": engine.status.last_error is None, "last_sync": engine.status.last_sync}

    # ---- dashboard ----------------------------------------------------------------
    @app.get("/")
    def dashboard():
        people = db.people()
        devices = db.devices()
        by_person: dict[int, list] = {}
        for d in devices:
            if d.person_id:
                by_person.setdefault(d.person_id, []).append(d)
        unassigned = [d for d in devices if d.person_id is None and not d.infrastructure]
        return render_template(
            "dashboard.html", people=people, by_person=by_person, unassigned=unassigned,
            policy=db.unassigned_policy(), status=engine.status,
        )

    @app.post("/people")
    def add_person():
        name = request.form.get("name", "").strip()
        level = request.form.get("level", "teen")
        if not name or level not in LEVELS:
            flash("Give the person a name and pick a protection level.", "error")
            return redirect(url_for("dashboard"))
        if any(p.name.lower() == name.lower() for p in db.people()):
            flash(f"There's already someone called {name}.", "error")
            return redirect(url_for("dashboard"))
        pid = db.add_person(name[:40], level, default_services_for(level))
        apply_now(deco=False)
        flash(f"Added {name}. Now pick which devices are theirs.", "ok")
        return redirect(url_for("person", pid=pid))

    def clues_for(devices) -> dict:
        activity = db.activity()
        return {d.mac: describe(d.mac, activity.get(d.mac)) for d in devices}

    # ---- a person -------------------------------------------------------------------
    def render_person(person, check=None, check_domain=None):
        devices = db.devices_of(person.id)
        candidates = [d for d in db.devices() if d.person_id is None and not d.infrastructure]
        try:
            blocked = engine.blocked_for(person)
            log_error = None
        except AdGuardError as exc:
            blocked, log_error = [], str(exc)
        return render_template(
            "person.html", person=person, devices=devices, candidates=candidates,
            catalog=services_catalog(), baseline=set(PROTECTED_BASELINE_SERVICES),
            child_defaults=CHILD_DEFAULT_SERVICES, blocked=blocked, log_error=log_error,
            check=check, check_domain=check_domain, clues=clues_for(devices + candidates),
            my_ip=request.remote_addr,
        )

    @app.get("/people/<int:pid>")
    def person(pid: int):
        return render_person(get_person(pid))

    @app.post("/people/<int:pid>/settings")
    def person_settings(pid: int):
        person = get_person(pid)
        name = request.form.get("name", "").strip()[:40] or person.name
        level = request.form.get("level", person.level)
        if level not in LEVELS:
            abort(400)
        if any(p.name.lower() == name.lower() and p.id != pid for p in db.people()):
            flash(f"There's already someone called {name}.", "error")
            return redirect(url_for("person", pid=pid))
        services = request.form.getlist("services")
        db.update_person(pid, name=name, level=level, blocked_services=services,
                         youtube_restricted=request.form.get("youtube") == "on")
        apply_now(deco=False)
        flash("Saved. The new rules are on now.", "ok")
        return redirect(url_for("person", pid=pid))

    @app.post("/people/<int:pid>/pause")
    def person_pause(pid: int):
        person = get_person(pid)
        paused = request.form.get("paused") == "1"
        db.update_person(pid, paused=paused)
        apply_now()
        flash(f"{person.name}'s internet is {'paused' if paused else 'back on'}.", "ok")
        return redirect(request.form.get("back") or url_for("person", pid=pid))

    @app.post("/people/<int:pid>/devices")
    def person_add_device(pid: int):
        get_person(pid)
        for mac in request.form.getlist("mac"):
            if db.device(mac):
                db.update_device(mac, person_id=pid)
        apply_now()
        return redirect(url_for("person", pid=pid))

    @app.post("/people/<int:pid>/devices/<mac>/remove")
    def person_remove_device(pid: int, mac: str):
        get_person(pid)
        device = db.device(mac)
        if device and device.person_id == pid:
            db.update_device(mac, person_id=None)
            apply_now()
        return redirect(url_for("person", pid=pid))

    @app.post("/people/<int:pid>/check")
    def person_check(pid: int):
        person = get_person(pid)
        domain = clean_domain(request.form.get("site", ""))
        if not domain:
            flash("Type a website address, like example.com.", "error")
            return redirect(url_for("person", pid=pid))
        try:
            result = engine.check_site(domain, owner_client_id(pid))
        except AdGuardError as exc:
            result = {"error": str(exc)}
        return render_person(person, check=result, check_domain=domain)

    @app.post("/people/<int:pid>/delete")
    def person_delete(pid: int):
        person = get_person(pid)
        db.delete_person(pid)
        apply_now()
        flash(f"Removed {person.name}. Their devices are now unassigned.", "ok")
        return redirect(url_for("dashboard"))

    # ---- unassigned devices --------------------------------------------------------
    @app.get("/unassigned")
    def unassigned():
        devices = [d for d in db.devices() if d.person_id is None and not d.infrastructure]
        return render_template("unassigned.html", policy=db.unassigned_policy(), devices=devices,
                               people=db.people(), catalog=services_catalog(),
                               baseline=set(PROTECTED_BASELINE_SERVICES), child_defaults=CHILD_DEFAULT_SERVICES)

    @app.post("/unassigned/settings")
    def unassigned_settings():
        policy = db.unassigned_policy()
        level = request.form.get("level", policy.level)
        policy.level = level if level in ("teen", "child") else "teen"
        policy.blocked_services = request.form.getlist("services")
        policy.youtube_restricted = request.form.get("youtube") == "on"
        db.save_unassigned_policy(policy)
        with engine.lock:
            try:
                engine.apply_unassigned_policy()
                flash("Saved. The new rules are on now.", "ok")
            except AdGuardError as exc:
                flash(f"Saved, but the filter couldn't be updated yet: {exc}", "error")
        return redirect(url_for("unassigned"))

    @app.post("/unassigned/pause")
    def unassigned_pause():
        policy = db.unassigned_policy()
        policy.paused = request.form.get("paused") == "1"
        db.save_unassigned_policy(policy)
        apply_now(deco=False)
        flash("Unassigned devices are " + ("paused." if policy.paused else "back on."), "ok")
        return redirect(request.form.get("back") or url_for("unassigned"))

    # ---- devices ----------------------------------------------------------------------
    @app.get("/devices")
    def devices():
        all_devices = db.devices()
        all_devices.sort(key=lambda d: (d.infrastructure, d.person_id is not None, not is_online(d), d.label.lower()))
        return render_template("devices.html", devices=all_devices, people=db.people(),
                               clues=clues_for(all_devices), my_ip=request.remote_addr)

    @app.post("/devices/<mac>")
    def device_update(mac: str):
        try:
            mac = normalize_mac(mac)
        except ValueError:
            abort(404)
        device = db.device(mac)
        if device is None:
            abort(404)
        owner = request.form.get("owner", "")
        person_id = int(owner) if owner.isdigit() and db.person(int(owner)) else None
        db.update_device(mac, name=request.form.get("name", device.name or "")[:60], person_id=person_id)
        if device.person_id != person_id:
            apply_now()
        flash(f"Saved {request.form.get('name') or 'device'}.", "ok")
        return redirect(url_for("devices") + f"#d-{mac.replace(':', '')}")

    @app.post("/devices/<mac>/forget")
    def device_forget(mac: str):
        try:
            db.forget_device(mac)
        except ValueError:
            abort(404)
        apply_now()
        flash("Removed the device from the list. It shows up again if it comes back online.", "ok")
        return redirect(url_for("devices"))

    @app.post("/devices/import")
    def devices_import():
        try:
            flash(engine.import_from_deco(), "ok")
            apply_now(deco=False)
        except DecoError as exc:
            flash(str(exc), "error")
        return redirect(url_for("devices"))

    # ---- status -----------------------------------------------------------------------
    def render_status(**extra):
        agh_info, lists, agh_error, active = None, [], None, {}
        try:
            agh_info = engine.agh.status()
            by_url = {f["url"]: f for f in engine.agh.filtering_status().get("filters") or []}
            for name, url in FILTER_LISTS:  # the lists Family Net relies on, always shown
                f = by_url.pop(url, None) or {}
                lists.append({"name": name, "added": bool(f), "enabled": bool(f.get("enabled")),
                              "rules_count": f.get("rules_count") or 0})
            for f in by_url.values():  # anything else someone turned on in AdGuard
                if f.get("enabled"):
                    lists.append({"name": f.get("name") or f["url"], "added": True, "enabled": True,
                                  "rules_count": f.get("rules_count") or 0})
            active = engine.recent_client_ips(minutes=30, max_pages=3)
        except AdGuardError as exc:
            agh_error = str(exc)
        known_ips = {d.ip for d in db.devices() if d.ip}
        return render_template("status.html", status=engine.status, agh=agh_info, lists=lists,
                               agh_error=agh_error, active=active,
                               lan_clients=[ip for ip in active if ip in known_ips], cfg=cfg, **extra)

    @app.get("/status")
    def status():
        return render_status()

    @app.post("/status/sync")
    def status_sync():
        engine.sync(baseline=True, deco_force=True)
        flash("Checked and reapplied every setting.", "ok")
        return redirect(url_for("status"))

    @app.post("/status/deco-test")
    def status_deco_test():
        try:
            flash(engine.deco_test(), "ok")
        except DecoError as exc:
            flash(str(exc), "error")
        return redirect(url_for("status"))

    @app.post("/status/network-check")
    def status_network_check():
        try:
            report = engine.network_check()
        except (DecoError, AdGuardError) as exc:
            flash(str(exc), "error")
            return redirect(url_for("status"))
        return render_status(report=report)

    @app.errorhandler(400)
    def bad_request(err):
        return render_template("error.html", message=getattr(err, "description", "Bad request")), 400

    @app.errorhandler(404)
    def not_found(err):
        return render_template("error.html", message="That page doesn't exist."), 404

    return app
