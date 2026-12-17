import re

import pytest

from familynet.web import create_app

SON_PHONE = "02:11:22:33:44:01"


@pytest.fixture
def client(stack, no_cloud_lookups):
    stack["net"].add("192.168.68.20", SON_PHONE)
    stack["engine"].sync()
    app = create_app(stack["engine"])
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c, stack


def csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(c):
    resp = c.post("/login", data={"password": "parent-password"})
    assert resp.status_code == 302


def test_pages_need_login(client):
    c, _ = client
    assert c.get("/").status_code == 302
    assert c.get("/healthz").status_code == 200
    resp = c.post("/login", data={"password": "wrong"})
    assert "That password isn" in resp.get_data(as_text=True)


def test_post_without_csrf_is_rejected(client):
    c, stack = client
    login(c)
    resp = c.post("/people", data={"name": "Sam", "level": "teen"})
    assert resp.status_code == 400
    assert stack["db"].people() == []


def test_full_flow(client):
    c, stack = client
    db, agh = stack["db"], stack["agh"]
    login(c)
    page = c.get("/").get_data(as_text=True)
    assert "1 device doesn’t belong to anyone yet" in page
    token = csrf(page)

    resp = c.post("/people", data={"name": "Sam", "level": "child", "csrf": token})
    assert resp.status_code == 302
    pid = db.people()[0].id
    assert "tiktok" in db.person(pid).blocked_services   # child defaults

    page = c.get(f"/people/{pid}").get_data(as_text=True)
    assert "Add devices" in page and SON_PHONE in page
    c.post(f"/people/{pid}/devices", data={"mac": SON_PHONE, "csrf": token})
    assert db.device(SON_PHONE).person_id == pid

    # Change rules: teen, keep only reddit, YouTube restricted off.
    c.post(f"/people/{pid}/settings", data={"name": "Sam", "level": "teen", "services": ["reddit"], "csrf": token})
    person = db.person(pid)
    assert person.level == "teen" and person.blocked_services == ["reddit"] and not person.youtube_restricted

    # Test-a-website uses the person's own rules.
    page = c.post(f"/people/{pid}/check", data={"site": "https://www.reddit.com/r/x", "csrf": token}).get_data(as_text=True)
    assert "www.reddit.com" in page and "Blocked app or site" in page
    page = c.post(f"/people/{pid}/check", data={"site": "example.com", "csrf": token}).get_data(as_text=True)
    assert "result-allowed" in page

    # Pause from the dashboard, then resume.
    c.post(f"/people/{pid}/pause", data={"paused": "1", "back": "/", "csrf": token})
    assert "192.168.68.20" in agh.access_list()["disallowed_clients"]
    assert "Internet paused" in c.get("/").get_data(as_text=True)
    c.post(f"/people/{pid}/pause", data={"paused": "0", "csrf": token})
    assert "192.168.68.20" not in agh.access_list()["disallowed_clients"]

    # Other pages render.
    for path in ("/devices", "/unassigned", "/status"):
        assert c.get(path).status_code == 200, path
    resp = c.post("/status/deco-test", data={"csrf": token}, follow_redirects=True)
    assert "Connected." in resp.get_data(as_text=True)
    resp = c.post("/status/network-check", data={"csrf": token})
    assert resp.status_code == 200

    # Rename a device and unassign it from the Devices page.
    c.post(f"/devices/{SON_PHONE}", data={"name": "Sam's iPhone", "owner": "", "csrf": token})
    assert db.device(SON_PHONE).name == "Sam's iPhone"
    assert db.device(SON_PHONE).person_id is None


def test_login_lockout(client):
    c, _ = client
    for _ in range(5):
        c.post("/login", data={"password": "nope"})
    resp = c.post("/login", data={"password": "parent-password"})
    assert "Too many wrong passwords" in resp.get_data(as_text=True)
