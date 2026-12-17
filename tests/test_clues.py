from familynet.clues import _short_maker, base_domain, classify, describe, maker
from familynet.db import DB

RASPBERRY_PI = "B8:27:EB:A5:35:15"
APPLE = "3C:22:FB:00:00:01"
SAMSUNG = "8C:71:F8:00:00:01"
PLAYSTATION = "00:D9:D1:00:00:01"
PRIVATE = "02:11:22:33:44:01"
UNKNOWN_MAKER_GUESS = "00:1A:2B:00:00:01"  # registered, but nothing to guess from the maker


def test_base_domain():
    assert base_domain("video-iad3-1.xx.fbcdn.net") == "fbcdn.net"
    assert base_domain("news.bbc.co.uk") == "bbc.co.uk"
    assert base_domain("example.com") == "example.com"


def test_classify():
    assert classify("v16m.tiktokv.com") == (None, "TikTok")
    assert classify("WWW.Roblox.com.") == (None, "Roblox")
    assert classify("captive.apple.com") == ("iPhone, iPad or Mac", None)  # apple.com itself is noise
    assert classify("log-ingestion.samsungotn.net") == ("Samsung TV", "samsungotn.net")
    assert classify("www.msftconnecttest.com") == ("Windows PC", None)
    assert classify("teams.microsoft.com") == (None, "Teams")
    assert classify("settings-win.data.microsoft.com") == (None, None)
    assert classify("www.example.org") == (None, "example.org")
    assert classify("printer.local") == (None, None)
    assert classify("68.168.192.in-addr.arpa") == (None, None)
    assert classify("_dns.resolver.arpa") == (None, None)
    assert classify("localhost") == (None, None)
    assert classify("") == (None, None)


def test_maker():
    assert maker(RASPBERRY_PI) == "Raspberry Pi"
    assert maker(APPLE) == "Apple"
    assert maker(SAMSUNG) == "Samsung"
    assert maker(PLAYSTATION) == "Sony PlayStation"
    assert maker(PRIVATE) is None  # private addresses don't reveal a maker
    assert _short_maker("ASUSTek COMPUTER INC.") == "ASUS"
    assert _short_maker("Shenzhen Example Widgets Co., Ltd.") == "Shenzhen Example Widgets"
    assert _short_maker("ACME WIDGETS INC.") == "Acme Widgets"


def test_describe_prefers_specific_clues():
    # A device-specific lookup beats the maker: this Samsung is a TV, not a phone.
    tv = describe(SAMSUNG, {"hints": [("Samsung TV", 4)], "uses": [("Netflix", 30), ("YouTube", 9)]})
    assert (tv.maker, tv.guess, tv.uses) == ("Samsung", "Samsung TV", ["Netflix", "YouTube"])
    # A maker's own guess beats a generic "which operating system" hint.
    ps = describe(PLAYSTATION, {"hints": [("Windows PC", 1)]})
    assert ps.guess == "PlayStation"
    # With a private address, the generic hint is the best there is.
    phone = describe(PRIVATE, {"hints": [("iPhone, iPad or Mac", 12)], "uses": [("TikTok", 40)]})
    assert (phone.maker, phone.guess, phone.uses) == (None, "iPhone, iPad or Mac", ["TikTok"])
    # Nothing known yet.
    assert describe(PRIVATE).empty
    assert describe(UNKNOWN_MAKER_GUESS).guess is None


def test_activity_is_tallied_trimmed_and_forgotten(tmp_path):
    db = DB(tmp_path / "t.db")
    db.record_sighting(PRIVATE, "192.168.68.20")
    db.add_activity({PRIVATE: {("use", "TikTok"): 3, ("use", "Roblox"): 1, ("hint", "iPhone, iPad or Mac"): 1}})
    db.add_activity({PRIVATE: {("use", "Roblox"): 5, ("use", "YouTube"): 2}}, keep=2)
    act = db.activity()[PRIVATE]
    assert act["uses"] == [("Roblox", 6), ("TikTok", 3)]  # YouTube trimmed: only the top 2 are kept
    assert act["hints"] == [("iPhone, iPad or Mac", 1)]
    db.forget_device(PRIVATE)
    assert db.activity() == {}
    db.close()
