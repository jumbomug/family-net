"""Clues that help you recognise a device: its maker and the apps it uses.

Three sources, none of which needs the Deco:
  * the maker, from the first half of the device's Wi-Fi/Ethernet address
    (not available for phones using a private address),
  * the kind of device, from addresses only certain devices look up
    (a Samsung TV's update server, Windows' connection test, ...),
  * the apps and sites the device uses most, from the filter's query log.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

try:  # netaddr ships the IEEE's list of which company owns which address block
    from netaddr import EUI, NotRegisteredError
except ImportError:  # pragma: no cover - the app still works, just without makers
    EUI = None

    class NotRegisteredError(Exception):
        pass

from .db import is_randomized_mac, normalize_mac

# ---- makers -------------------------------------------------------------------
_MAKER_NAMES = [  # (substring of the registered company name, short name)
    ("apple", "Apple"), ("samsung", "Samsung"), ("google", "Google"), ("amazon", "Amazon"),
    ("microsoft", "Microsoft"), ("nintendo", "Nintendo"), ("sony interactive", "Sony PlayStation"),
    ("sony", "Sony"), ("lg electronics", "LG"), ("lg innotek", "LG"), ("roku", "Roku"),
    ("sonos", "Sonos"), ("raspberry pi", "Raspberry Pi"), ("espressif", "Espressif"),
    ("tp-link", "TP-Link"), ("tp link", "TP-Link"), ("intel", "Intel"), ("hon hai", "Foxconn"),
    ("foxconn", "Foxconn"), ("liteon", "Lite-On"), ("lite-on", "Lite-On"), ("azurewave", "AzureWave"),
    ("realtek", "Realtek"), ("murata", "Murata"), ("motorola", "Motorola"), ("huawei", "Huawei"),
    ("xiaomi", "Xiaomi"), ("oneplus", "OnePlus"), ("hewlett", "HP"), ("hp inc", "HP"),
    ("dell", "Dell"), ("lenovo", "Lenovo"), ("asustek", "ASUS"), ("vizio", "Vizio"),
    ("tcl", "TCL"), ("hisense", "Hisense"), ("ring llc", "Ring"), ("ecobee", "ecobee"),
    ("signify", "Philips Hue"), ("philips lighting", "Philips Hue"), ("meta platforms", "Meta"),
    ("oculus", "Meta"), ("valve", "Valve"), ("nest labs", "Google Nest"), ("wyze", "Wyze"),
    ("brother", "Brother"), ("canon", "Canon"), ("seiko epson", "Epson"),
]
_LEGAL_SUFFIX = re.compile(
    r"(?:[\s,]+(?:inc|incorporated|corp|corporation|corporate|co|company|ltd|limited|llc|gmbh|"
    r"s\.?a|ag|plc|technologies|technology|electronics|international|trading|foundation|"
    r"computer|communications?|holdings?|group)\.?)+\s*$", re.I)

# What a maker on its own says about the device.
_MAKER_GUESS = {
    "Apple": "iPhone, iPad, Mac or other Apple device",
    "Nintendo": "Nintendo Switch",
    "Sony PlayStation": "PlayStation",
    "Microsoft": "Xbox or Surface",
    "Roku": "Roku",
    "Sonos": "Sonos speaker",
    "Raspberry Pi": "Raspberry Pi",
    "Amazon": "Amazon device (Echo, Fire TV, Kindle or Ring)",
    "Google": "Google device (Pixel, Nest or Chromecast)",
    "Google Nest": "Google Nest",
    "Espressif": "Smart-home gadget (plug, bulb, camera…)",
    "Ring": "Ring camera or doorbell",
    "ecobee": "ecobee thermostat",
    "Philips Hue": "Philips Hue bridge",
    "Meta": "Meta Quest",
    "Valve": "Steam Deck",
    "Wyze": "Wyze camera",
    "Vizio": "Vizio TV",
    "Brother": "Brother printer",
    "Canon": "Canon printer or camera",
    "Epson": "Epson printer",
}


def _short_maker(org: str) -> str:
    low = org.lower()
    for needle, short in _MAKER_NAMES:
        if needle in low:
            return short
    name = _LEGAL_SUFFIX.sub("", org).strip(" ,.")
    if name.isupper() and len(name) > 4:
        name = name.title()
    return name or org


@lru_cache(maxsize=4096)
def maker(mac: str) -> str | None:
    """The company that made the device's network chip, or None if unknown/private."""
    if EUI is None or is_randomized_mac(mac):
        return None
    try:
        org = EUI(normalize_mac(mac)).oui.registration().org
    except (NotRegisteredError, ValueError, IndexError, KeyError):
        return None
    return _short_maker(org)


# ---- what DNS lookups say ---------------------------------------------------------
# Lookups only one kind of device makes. "generic" ones say only which family
# of operating system a device runs, so a maker's own guess beats them.
_DEVICE_HINTS = [  # (domain suffix, guess, specific?)
    ("samsungotn.net", "Samsung TV", True),
    ("samsungcloudsolution.com", "Samsung TV", True),
    ("samsungcloudsolution.net", "Samsung TV", True),
    ("lgtvsdp.com", "LG TV", True),
    ("lgtvcommon.com", "LG TV", True),
    ("roku.com", "Roku TV or streaming stick", True),
    ("firetvcaptiveportal.com", "Amazon Fire TV", True),
    ("oculus.com", "Meta Quest", True),
    ("oculuscdn.com", "Meta Quest", True),
    ("hpeprint.com", "HP printer", True),
    ("msftconnecttest.com", "Windows PC", False),
    ("msftncsi.com", "Windows PC", False),
    ("captive.apple.com", "iPhone, iPad or Mac", False),
    ("connectivitycheck.gstatic.com", "Android device (phone, tablet or TV)", False),
    ("connectivitycheck.android.com", "Android device (phone, tablet or TV)", False),
]
_SPECIFIC = {guess for _, guess, specific in _DEVICE_HINTS if specific}

# Friendly names for the services behind common domains.
_APPS = {
    "tiktok.com": "TikTok", "tiktokv.com": "TikTok", "tiktokcdn.com": "TikTok", "tiktokcdn-us.com": "TikTok",
    "tiktokv.us": "TikTok", "byteoversea.com": "TikTok", "ibytedtos.com": "TikTok",
    "snapchat.com": "Snapchat", "sc-cdn.net": "Snapchat", "snapkit.com": "Snapchat", "snap-dev.net": "Snapchat",
    "instagram.com": "Instagram", "cdninstagram.com": "Instagram",
    "facebook.com": "Facebook", "fbcdn.net": "Facebook/Instagram", "messenger.com": "Messenger",
    "whatsapp.net": "WhatsApp", "whatsapp.com": "WhatsApp",
    "discord.com": "Discord", "discord.gg": "Discord", "discordapp.com": "Discord",
    "discordapp.net": "Discord", "discord.media": "Discord",
    "roblox.com": "Roblox", "rbxcdn.com": "Roblox", "rbx.com": "Roblox",
    "youtube.com": "YouTube", "googlevideo.com": "YouTube", "ytimg.com": "YouTube", "youtu.be": "YouTube",
    "youtubekids.com": "YouTube Kids",
    "netflix.com": "Netflix", "nflxvideo.net": "Netflix", "nflximg.net": "Netflix", "nflxso.net": "Netflix",
    "nflxext.com": "Netflix",
    "disneyplus.com": "Disney+", "dssott.com": "Disney+", "bamgrid.com": "Disney+",
    "hulu.com": "Hulu", "hulustream.com": "Hulu",
    "primevideo.com": "Prime Video", "amazonvideo.com": "Prime Video", "aiv-cdn.net": "Prime Video",
    "max.com": "Max", "hbomax.com": "Max",
    "spotify.com": "Spotify", "scdn.co": "Spotify", "spotifycdn.com": "Spotify",
    "twitch.tv": "Twitch", "ttvnw.net": "Twitch", "jtvnw.net": "Twitch",
    "reddit.com": "Reddit", "redd.it": "Reddit", "redditmedia.com": "Reddit", "redditstatic.com": "Reddit",
    "twitter.com": "X (Twitter)", "x.com": "X (Twitter)", "twimg.com": "X (Twitter)",
    "pinterest.com": "Pinterest", "pinimg.com": "Pinterest",
    "telegram.org": "Telegram", "t.me": "Telegram",
    "epicgames.com": "Fortnite / Epic Games", "epicgames.dev": "Fortnite / Epic Games",
    "fortnite.com": "Fortnite / Epic Games", "unrealengine.com": "Fortnite / Epic Games",
    "minecraft.net": "Minecraft", "mojang.com": "Minecraft", "minecraftservices.com": "Minecraft",
    "steampowered.com": "Steam", "steamcontent.com": "Steam", "steamserver.net": "Steam",
    "steamstatic.com": "Steam", "steamcommunity.com": "Steam",
    "xboxlive.com": "Xbox network", "xbox.com": "Xbox network",
    "playstation.net": "PlayStation Network", "playstation.com": "PlayStation Network",
    "nintendo.net": "Nintendo online", "nintendo.com": "Nintendo online",
    "ea.com": "EA games", "activision.com": "Call of Duty / Activision", "callofduty.com": "Call of Duty / Activision",
    "riotgames.com": "Riot Games", "supercell.com": "Supercell games",
    "openai.com": "ChatGPT", "chatgpt.com": "ChatGPT", "character.ai": "Character.AI",
    "zoom.us": "Zoom", "duolingo.com": "Duolingo",
    "kik.com": "Kik", "omegle.com": "Omegle", "wizz.chat": "Wizz",
    "office.com": "Microsoft 365", "office.net": "Microsoft 365", "microsoftonline.com": "Microsoft 365",
    "teams.microsoft.com": "Teams",
    "nest.com": "Google Nest", "ring.com": "Ring", "sonos.com": "Sonos", "alexa.com": "Alexa",
    "amazonalexa.com": "Alexa",
}

# Background lookups nearly every device makes; they say nothing about the device.
_NOISE = {
    "apple.com", "apple-dns.net", "aaplimg.com", "mzstatic.com", "cdn-apple.com", "apple-cloudkit.com",
    "icloud.com", "icloud-content.com", "apple.news", "google.com", "bing.com",
    "googleapis.com", "gstatic.com", "googleusercontent.com", "ggpht.com", "gvt1.com", "gvt2.com",
    "gvt3.com", "1e100.net", "doubleclick.net", "google-analytics.com", "googlesyndication.com",
    "googleadservices.com", "googletagmanager.com", "googletagservices.com", "app-measurement.com",
    "firebaseio.com", "firebaseinstallations.googleapis.com", "crashlytics.com", "android.com",
    "akamai.net", "akamaiedge.net", "akadns.net", "akamaihd.net", "akamaized.net", "edgekey.net",
    "edgesuite.net", "cloudfront.net", "amazonaws.com", "fastly.net", "fastly-edge.com", "fastlylb.net",
    "cloudflare.com", "cloudflare-dns.com", "cloudflare.net", "azureedge.net", "azurefd.net",
    "trafficmanager.net", "msedge.net", "windows.com", "windows.net", "microsoft.com", "windowsupdate.com",
    "msftconnecttest.com", "msftncsi.com", "live.com", "skype.com", "bing.net", "msn.com",
    "ntp.org", "time.apple.com", "facebook.net", "branch.io", "adjust.com", "appsflyer.com", "sentry.io",
    "segment.io", "amplitude.com", "braze.com", "onesignal.com", "mixpanel.com", "newrelic.com",
    "datadoghq.com", "bugsnag.com", "adnxs.com", "criteo.com", "scorecardresearch.com", "demdex.net",
    "omtrdc.net", "digicert.com", "letsencrypt.org", "sectigo.com", "usertrust.com", "pki.goog",
    "amazon.com", "amazon-adsystem.com", "media-amazon.com", "ssl-images-amazon.com", "samsung.com",
    "samsungcloud.com", "samsungosp.com", "tplinkcloud.com", "tplinkdeco.net", "tp-link.com",
    "arpa", "local", "lan", "home", "internal", "localdomain",
}
_LOCAL_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain", ".localhost")
_TWO_LEVEL = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp",
    "or.jp", "com.br", "com.mx", "co.in", "co.za", "com.cn", "com.tw", "com.hk", "com.sg", "co.kr",
    "com.tr", "com.ar", "com.co", "co.il",
}


def base_domain(name: str) -> str:
    """'video-iad3.xx.fbcdn.net' -> 'fbcdn.net'; 'news.bbc.co.uk' -> 'bbc.co.uk'."""
    labels = name.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _TWO_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def classify(name: str) -> tuple[str | None, str | None]:
    """(device guess, app or site) for one looked-up name; either may be None."""
    name = (name or "").strip().lower().rstrip(".")
    if "." not in name or name.startswith("_") or name.endswith(_LOCAL_SUFFIXES):
        return None, None
    guess = next((g for suffix, g, _ in _DEVICE_HINTS if name == suffix or name.endswith("." + suffix)), None)
    if name in _APPS:  # a few entries are full host names
        return guess, _APPS[name]
    base = base_domain(name)
    if base in _NOISE or name in _NOISE:
        return guess, None
    return guess, _APPS.get(base, base)


@dataclass
class Clues:
    maker: str | None = None
    guess: str | None = None
    uses: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.maker or self.guess or self.uses)


def describe(mac: str, activity: dict | None = None, *, max_uses: int = 6) -> Clues:
    """Put together what we know about one device.

    `activity` is {"hints": [(guess, hits), ...], "uses": [(app, hits), ...]},
    most-used first, as DB.activity() returns it.
    """
    activity = activity or {}
    made_by = maker(mac)
    hints = [h for h, _ in activity.get("hints", [])]
    specific = [h for h in hints if h in _SPECIFIC]
    guess = (specific[0] if specific else None) or _MAKER_GUESS.get(made_by or "") or (hints[0] if hints else None)
    uses = [u for u, _ in activity.get("uses", [])][:max_uses]
    return Clues(maker=made_by, guess=guess, uses=uses)
