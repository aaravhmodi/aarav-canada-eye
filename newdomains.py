"""
Brand names in the last week's newly registered domains (hagezi/nrd list, GPL-3.0).
The list is read line by line and only matches are kept.
"""
import re
import urllib.request

FEED = "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd7.txt"

# Matched anywhere in the name: long enough not to turn up inside ordinary words.
ANYWHERE = {"scotiabank": "scotiabank.com", "desjardins": "desjardins.com", "canadapost": "canadapost-postescanada.ca",
            "postescanada": "canadapost-postescanada.ca", "royalbank": "rbc.com", "tdcanadatrust": "td.com",
            "wealthsimple": "wealthsimple.com", "questrade": "questrade.com", "interacetransfer": "interac.ca"}
# Must be a whole hyphen-separated word: "interactive" is not Interac.
WORD = {"interac": "interac.ca"}
# Short names need a bait word beside them as well.
SHORT = {"rbc": "rbc.com", "cibc": "cibc.com", "bmo": "bmo.com", "scotia": "scotiabank.com"}
BAIT = {"login", "secure", "verify", "refund", "support", "alert", "alerts", "account", "online", "bank",
        "banking", "reward", "rewards", "deposit", "transfer", "etransfer", "security", "signin"}
OFFICIAL = {"interac.ca", "scotiabank.com", "desjardins.com", "rogers.com", "canadapost-postescanada.ca",
            "canadapost.ca", "rbc.com", "rbcroyalbank.com", "td.com", "tdcanadatrust.com", "cibc.com", "bmo.com",
            "wealthsimple.com", "questrade.com"}
QUICK = re.compile("|".join([*ANYWHERE, *WORD, *SHORT]))


def match(domain):
    """The brand's real domain if this name borrows it, else None."""
    if domain in OFFICIAL or not QUICK.search(domain):
        return None
    name = domain.rsplit(".", 1)[0]
    for text, brand in ANYWHERE.items():
        if text in name:
            return brand
    words = set(re.split(r"[-.]", name))
    for text, brand in WORD.items():
        if text in words:
            return brand
    for text, brand in SHORT.items():
        if text in words and words & BAIT and "nova" not in words:
            return brand
    return None


def matches(lines):
    for line in lines:
        domain = line.strip().lower()
        brand = match(domain) if domain and not domain.startswith("#") else None
        if brand:
            yield brand, domain


def scan():
    request = urllib.request.Request(FEED, headers={"User-Agent": "Mozilla/5.0 (compatible; threat-brief/1.0)"})
    with urllib.request.urlopen(request, timeout=300) as response:
        return list(matches(line.decode("utf-8", "replace") for line in response))
