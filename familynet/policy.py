"""What each protection level means, in AdGuard Home terms."""

from __future__ import annotations

from dataclasses import dataclass

LEVEL_INFO = {
    "adult": {
        "title": "Adult",
        "summary": "No content filtering. Still blocks known malware and phishing sites.",
    },
    "teen": {
        "title": "Teen",
        "summary": "Blocks adult content, VPNs and other ways around the filter. Forces "
                   "SafeSearch, with YouTube Restricted Mode unless you turn it off below.",
    },
    "child": {
        "title": "Child",
        "summary": "Everything in Teen, plus social media and chat apps start out blocked. "
                   "You can change the app list below.",
    },
}

# Always blocked for Teen, Child and unassigned devices.
PROTECTED_BASELINE_SERVICES = [
    "icloud_private_relay",            # hides browsing from the DNS filter
    "onlyfans",
    "grindr", "plenty_of_fish", "tinder", "wizz",                       # dating
    "betano", "betfair", "betway", "blaze", "fdj_united",              # gambling
]

# Child level starts with these blocked; the parent can untick any of them.
CHILD_DEFAULT_SERVICES = [
    "4chan", "9gag", "discord", "instagram", "kik", "reddit", "snapchat",
    "telegram", "tiktok", "tumblr", "twitter",
]

SAFE_SEARCH_ENGINES = ("bing", "duckduckgo", "ecosia", "google", "pixabay", "yandex")

AGH_TAG = {"adult": "user_admin", "teen": "user_regular", "child": "user_child"}


@dataclass
class Rules:
    """The AdGuard Home settings for one person (or for unassigned devices)."""
    filtering_enabled: bool
    parental_enabled: bool
    safebrowsing_enabled: bool
    safe_search: dict
    blocked_services: list[str]


def baseline_for(level: str) -> list[str]:
    return [] if level == "adult" else list(PROTECTED_BASELINE_SERVICES)


def rules_for(level: str, chosen_services: list[str], youtube_restricted: bool,
              available_services: set[str] | None = None) -> Rules:
    protected = level != "adult"
    services = set(chosen_services) | set(baseline_for(level))
    if available_services is not None:
        services &= available_services  # AdGuard rejects IDs it doesn't know
    safe_search = {"enabled": protected, "youtube": protected and youtube_restricted}
    safe_search.update({engine: protected for engine in SAFE_SEARCH_ENGINES})
    return Rules(
        # Blocklists (adult sites, VPN/bypass, ads/trackers) and the extra rules
        # apply only to protected people; adults are left alone.
        filtering_enabled=protected,
        parental_enabled=protected,
        safebrowsing_enabled=True,
        safe_search=safe_search,
        blocked_services=sorted(services),
    )


def default_services_for(level: str) -> list[str]:
    return list(CHILD_DEFAULT_SERVICES) if level == "child" else []
