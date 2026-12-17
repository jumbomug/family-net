from familynet.db import DB, is_randomized_mac, normalize_mac
from familynet.discovery import default_gateway, read_arp
from familynet.engine import RULES_BEGIN, RULES_END, merge_managed_rules
from familynet.policy import PROTECTED_BASELINE_SERVICES, rules_for
from familynet.web import clean_domain


def test_normalize_and_randomized_mac():
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert is_randomized_mac("02:00:00:00:00:01")
    assert is_randomized_mac("de:ad:be:ef:00:01")  # E -> locally administered
    assert not is_randomized_mac("00:1A:2B:3C:4D:5E")


def test_read_arp_skips_incomplete(tmp_path):
    arp = tmp_path / "arp"
    arp.write_text(
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.68.1     0x1         0x2         50:91:e3:00:00:01     *        eth0\n"
        "192.168.68.50    0x1         0x2         4a:11:22:33:44:55     *        eth0\n"
        "192.168.68.77    0x1         0x0         00:00:00:00:00:00     *        eth0\n"
    )
    assert read_arp(str(arp)) == {
        "192.168.68.1": "50:91:E3:00:00:01",
        "192.168.68.50": "4A:11:22:33:44:55",
    }


def test_default_gateway(tmp_path):
    route = tmp_path / "route"
    route.write_text("Iface\tDestination\tGateway\n"
                     "eth0\t0044A8C0\t00000000\n"
                     "eth0\t00000000\t0144A8C0\n")
    assert default_gateway(str(route)) == "192.168.68.1"


def test_merge_managed_rules_keeps_user_rules():
    first = merge_managed_rules(["||example.org^"])
    assert first[0] == "||example.org^"
    assert RULES_BEGIN in first and RULES_END in first
    # Running again doesn't duplicate the block, and edits inside it are replaced.
    edited = first[:2] + ["||tampered.example^"] + first[2:]
    again = merge_managed_rules(edited + ["@@||allowed.example^"])
    assert again.count(RULES_BEGIN) == 1
    assert "||tampered.example^" not in again
    assert "@@||allowed.example^" in again


def test_rules_for_levels():
    adult = rules_for("adult", ["tiktok"], True)
    assert not adult.filtering_enabled and not adult.parental_enabled
    assert adult.safebrowsing_enabled
    assert adult.safe_search["enabled"] is False
    assert adult.blocked_services == ["tiktok"]

    teen = rules_for("teen", [], False)
    assert teen.filtering_enabled and teen.parental_enabled
    assert teen.safe_search["google"] and teen.safe_search["enabled"]
    assert teen.safe_search["youtube"] is False
    assert set(PROTECTED_BASELINE_SERVICES) <= set(teen.blocked_services)

    limited = rules_for("child", ["tiktok", "not-a-service"], True, available_services={"tiktok", "tinder"})
    assert limited.blocked_services == ["tiktok", "tinder"]


def test_clean_domain():
    assert clean_domain("https://www.Example.com/path?q=1") == "www.example.com"
    assert clean_domain("reddit.com") == "reddit.com"
    assert clean_domain("  ") == ""


def test_record_sighting_moves_ip_and_keeps_user_names(tmp_path):
    db = DB(tmp_path / "t.db")
    assert db.record_sighting("02:00:00:00:00:01", "10.0.0.5", name="phone.lan", name_source="dns")
    db.update_device("02:00:00:00:00:01", name="Sam's phone")
    assert not db.record_sighting("02:00:00:00:00:01", "10.0.0.5", name="other", name_source="deco")
    assert db.device("02:00:00:00:00:01").name == "Sam's phone"
    # Another device takes over the IP: the first one loses it.
    db.record_sighting("02:00:00:00:00:02", "10.0.0.5")
    assert db.device("02:00:00:00:00:01").ip is None
    assert db.device("02:00:00:00:00:02").ip == "10.0.0.5"
    # Deco names beat reverse-DNS guesses.
    db.record_sighting("02:00:00:00:00:03", "10.0.0.6", name="Galaxy-Tab", name_source="deco")
    db.record_sighting("02:00:00:00:00:03", "10.0.0.6", name="android-1234.lan", name_source="dns")
    assert db.device("02:00:00:00:00:03").name == "Galaxy-Tab"
    db.close()
