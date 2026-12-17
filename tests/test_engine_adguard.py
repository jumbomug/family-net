"""End-to-end tests against a real AdGuard Home (see conftest.py)."""

from familynet.engine import RULES_BEGIN, owner_client_id

SON_PHONE = "02:11:22:33:44:01"     # private (randomized) address
SON_LAPTOP = "00:1A:2B:3C:4D:02"
PARENT_PHONE = "00:1A:2B:3C:4D:03"
NEW_PHONE = "06:99:88:77:66:55"


def reason(agh, host, client):
    return agh.check_host(host, client)["reason"]


def our_clients(agh):
    return {c["name"]: c for c in agh.clients()["clients"]}


def test_first_run_installs_and_sets_baseline(stack):
    agh, engine = stack["agh"], stack["engine"]
    assert agh.needs_install()
    status = engine.sync()
    assert status.last_error is None, status.last_error
    assert not agh.needs_install()

    info = agh.dns_info()
    assert info["ratelimit"] == 0
    assert info["blocking_mode"] == "nxdomain"
    assert info["local_ptr_upstreams"] == ["192.168.68.1"]
    filtering = agh.filtering_status()
    assert RULES_BEGIN in filtering["user_rules"]
    assert agh.parental_enabled() and agh.safebrowsing_enabled()
    # Unassigned devices fall under the global settings: protected by default.
    assert agh.safesearch()["enabled"] is True
    assert "icloud_private_relay" in agh.global_blocked_services()["ids"]
    # Something nobody has claimed gets the filter's extra rules.
    assert reason(agh, "use-application-dns.net", "192.168.68.200") == "FilteredBlackList"


def test_people_rules_and_moving_devices(stack, no_cloud_lookups):
    db, agh, net, engine = stack["db"], stack["agh"], stack["net"], stack["engine"]
    net.add("192.168.68.20", SON_PHONE)
    net.add("192.168.68.21", SON_LAPTOP)
    net.add("192.168.68.30", PARENT_PHONE)
    engine.sync()

    son = db.add_person("Sam", "child", ["tiktok", "reddit"])
    parent = db.add_person("Alex", "adult", [])
    db.update_device(SON_PHONE, person_id=son)
    db.update_device(SON_LAPTOP, person_id=son)
    db.update_device(PARENT_PHONE, person_id=parent)
    status = engine.sync()
    # Blocklist downloads need the internet, so ignore those warnings here.
    other_warnings = [w for w in status.warnings if "blocklist" not in w]
    assert status.last_error is None and not other_warnings, (status.last_error, other_warnings)

    clients = our_clients(agh)
    assert set(clients) == {"Sam", "Alex"}
    assert owner_client_id(son) in clients["Sam"]["ids"]
    assert {"192.168.68.20", "192.168.68.21"} <= set(clients["Sam"]["ids"])

    # Sam: blocked services and the extra rules apply, from any of his devices.
    assert reason(agh, "www.tiktok.com", "192.168.68.20") == "FilteredBlockedService"
    assert reason(agh, "tinder.com", "192.168.68.21") == "FilteredBlockedService"   # always blocked
    assert reason(agh, "use-application-dns.net", "192.168.68.21") == "FilteredBlackList"
    # Alex: none of that.
    assert reason(agh, "www.tiktok.com", "192.168.68.30") == "NotFilteredNotFound"
    assert reason(agh, "use-application-dns.net", "192.168.68.30") == "NotFilteredNotFound"
    assert clients["Alex"]["filtering_enabled"] is False

    # Hand the laptop to Alex: the IP has to move between AdGuard clients.
    db.update_device(SON_LAPTOP, person_id=parent)
    assert engine.sync().last_error is None
    clients = our_clients(agh)
    assert "192.168.68.21" in clients["Alex"]["ids"]
    assert "192.168.68.21" not in clients["Sam"]["ids"]
    assert reason(agh, "www.tiktok.com", "192.168.68.21") == "NotFilteredNotFound"

    # The phone's private address changes: the "new" phone is filtered, not let through.
    net.table.pop("192.168.68.20")
    net.add("192.168.68.22", NEW_PHONE)
    engine.sync()
    assert db.device(NEW_PHONE).person_id is None
    assert reason(agh, "use-application-dns.net", "192.168.68.22") == "FilteredBlackList"
    assert reason(agh, "tinder.com", "192.168.68.22") == "FilteredBlockedService"

    # Renaming and removing people is reflected in AdGuard.
    db.update_person(son, name="Samuel")
    engine.sync()
    assert set(our_clients(agh)) == {"Samuel", "Alex"}
    db.delete_person(son)
    engine.sync()
    assert set(our_clients(agh)) == {"Alex"}
    assert db.device(SON_PHONE).person_id is None


def test_pause_uses_access_list_and_deco(stack):
    db, agh, net, deco, engine = stack["db"], stack["agh"], stack["net"], stack["deco"], stack["engine"]
    net.add("192.168.68.20", SON_PHONE)
    net.add("192.168.68.30", PARENT_PHONE)
    engine.sync()
    son = db.add_person("Sam", "teen", [])
    db.update_device(SON_PHONE, person_id=son)
    engine.sync()
    logins_before = deco.logins

    # Someone already blocked something by hand; we must leave it alone.
    access = agh.access_list()
    access["disallowed_clients"] = ["192.168.68.99"]
    agh.set_access_list(access)
    deco.blocked["0A:0A:0A:0A:0A:0A"] = "manual"

    db.update_person(son, paused=True)
    engine.sync()
    assert set(agh.access_list()["disallowed_clients"]) == {"192.168.68.20", "192.168.68.99"}
    assert set(deco.blocked) == {SON_PHONE, "0A:0A:0A:0A:0A:0A"}
    assert deco.logins == logins_before + 1

    # Nothing changed: no extra Deco logins (each one can sign the Deco app out).
    engine.sync()
    assert deco.logins == logins_before + 1

    db.update_person(son, paused=False)
    engine.sync()
    assert agh.access_list()["disallowed_clients"] == ["192.168.68.99"]
    assert set(deco.blocked) == {"0A:0A:0A:0A:0A:0A"}


def test_deco_failures_are_reported_and_do_not_stop_dns_pause(stack):
    db, agh, net, deco, engine = stack["db"], stack["agh"], stack["net"], stack["deco"], stack["engine"]
    net.add("192.168.68.20", SON_PHONE)
    engine.sync()
    son = db.add_person("Sam", "teen", [])
    db.update_device(SON_PHONE, person_id=son)
    db.update_person(son, paused=True)

    deco.fail = True
    status = engine.sync()
    assert status.last_error is None
    assert "simulated login failure" in status.deco_error
    assert "192.168.68.20" in agh.access_list()["disallowed_clients"]

    # A firmware that accepts the call but doesn't block is caught too.
    deco.fail, deco.ignore_blocks = False, True
    engine.sync_deco(force=True)
    assert "didn't block" in engine.status.deco_error


def test_unassigned_policy_and_pause(stack):
    db, agh, net, engine = stack["db"], stack["agh"], stack["net"], stack["engine"]
    net.add("192.168.68.1", "50:91:E3:00:00:01")   # the main Deco
    net.add("192.168.68.40", NEW_PHONE)
    engine.sync()
    assert db.device("50:91:E3:00:00:01").infrastructure

    policy = db.unassigned_policy()
    policy.level, policy.blocked_services, policy.youtube_restricted = "child", ["discord"], False
    db.save_unassigned_policy(policy)
    engine.apply_unassigned_policy()
    assert "discord" in agh.global_blocked_services()["ids"]
    assert agh.safesearch()["youtube"] is False
    assert reason(agh, "discord.com", "192.168.68.40") == "FilteredBlockedService"

    policy.paused = True
    db.save_unassigned_policy(policy)
    engine.sync()
    disallowed = agh.access_list()["disallowed_clients"]
    assert "192.168.68.40" in disallowed
    assert "192.168.68.1" not in disallowed   # never cut off the router itself


def test_deco_units_are_never_blocked_and_do_not_cause_repeat_logins(stack):
    db, net, deco, engine = stack["db"], stack["net"], stack["deco"], stack["engine"]
    node = "AA:00:00:00:00:01"   # one of the fake Deco's own units
    net.add("192.168.68.2", node)
    net.add("192.168.68.20", SON_PHONE)
    engine.sync()
    son = db.add_person("Sam", "teen", [])
    db.update_device(node, person_id=son)       # assigned by mistake
    db.update_device(SON_PHONE, person_id=son)
    db.update_person(son, paused=True)
    engine.sync()
    assert set(deco.blocked) == {SON_PHONE}
    logins = deco.logins
    engine.sync()
    engine.sync()
    assert deco.logins == logins
    assert db.device(node).infrastructure
