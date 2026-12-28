"""
The review queue for lookalike web addresses: score them from public records, let a person
decide, prepare the report, and watch whether the address goes down.

Nothing here visits a suspect site, and nothing is sent anywhere on its own.
"""
import json
import os
import socket
import statistics
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime
from html import escape
from pathlib import Path

DATA = Path(os.environ.get("DATA_DIR", Path(__file__).parent / "data")) / "domains.json"
BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
AGENT = "Mozilla/5.0 (compatible; threat-brief/1.0)"
RISKY_TLDS = {"bond", "help", "win", "cfd", "xin", "top", "sbs", "icu"}
BRAND_MAIL = {"interac.ca": "phishing@interac.ca", "scotiabank.com": "phishing@scotiabank.com",
              "rbc.com": "phishing@rbc.com", "td.com": "phishing@td.com", "bmo.com": "phishing@bmo.com",
              "cibc.com": "fraud@cibc.com"}
VERDICTS = {"suspicious", "ignored", "reported", "new"}

LOCK = threading.Lock()
DOMAINS = {}
SERVERS = {}


def today():
    return date.today().isoformat()


def load():
    if DATA.exists():
        DOMAINS.update(json.loads(DATA.read_text(encoding="utf-8")))


def save():
    DATA.parent.mkdir(exist_ok=True)
    temporary = DATA.with_suffix(".tmp")
    temporary.write_text(json.dumps(DOMAINS), encoding="utf-8")
    temporary.replace(DATA)


def registrable(domain):
    parts = domain.lower().rstrip(".").split(".")
    keep = 3 if len(parts) > 2 and parts[-2] in ("co", "com", "net", "org", "gov", "ac") else 2
    return ".".join(parts[-keep:])


def get_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "application/rdap+json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read(2_000_000))


def parse_rdap(record):
    """Registration date, status flags, registrar and its abuse address."""
    out = {"registered": "", "status": record.get("status", []), "registrar": "", "abuse": ""}
    for event in record.get("events", []):
        if event.get("eventAction") == "registration":
            out["registered"] = event.get("eventDate", "")[:10]

    def walk(entities, inside_registrar=False):
        for entity in entities:
            roles = entity.get("roles", [])
            card = {f[0]: f[3] for f in (entity.get("vcardArray") or [None, []])[1] if len(f) > 3}
            if "registrar" in roles:
                out["registrar"] = str(card.get("fn", ""))
            if "abuse" in roles and (inside_registrar or "registrar" in roles):
                out["abuse"] = str(card.get("email", ""))
            walk(entity.get("entities", []), inside_registrar or "registrar" in roles)

    walk(record.get("entities", []))
    return out


def rdap(domain):
    """The registry's record, {} if the address is not registered, None if we cannot tell."""
    name = registrable(domain).encode("idna").decode()
    if not SERVERS:
        for suffixes, urls in get_json(BOOTSTRAP)["services"]:
            SERVERS.update({suffix: urls[0] for suffix in suffixes})
    server = SERVERS.get(name.rsplit(".", 1)[-1])
    if not server:
        return None
    try:
        return parse_rdap(get_json(f"{server.rstrip('/')}/domain/{urllib.parse.quote(name)}"))
    except urllib.error.HTTPError as error:
        return {} if error.code == 404 else None
    except (OSError, ValueError):
        return None


def resolves(domain):
    try:
        socket.getaddrinfo(domain.encode("idna").decode(), None)
        return True
    except socket.gaierror as error:
        return False if error.errno == socket.EAI_NONAME else None
    except (OSError, UnicodeError):
        return None


def score(item, now=None):
    """Points and the reasons for them. Orders the queue; it does not decide anything."""
    now = now or date.today()
    reasons = []
    kind = item.get("kind", "")
    if kind in ("homoglyph", "cyrillic"):
        reasons.append((30, "looks identical to the real name"))
    elif kind == "tld-swap":
        reasons.append((15, "same name, different ending"))
    elif kind == "dictionary":
        reasons.append((20, "brand name with other words"))
    else:
        reasons.append((20, "one typo away from the real name"))
    registered = item.get("registered")
    if registered:
        age = (now - datetime.strptime(registered, "%Y-%m-%d").date()).days
        if age < 7:
            reasons.append((20, "registered this week"))
        elif age <= 30:
            reasons.append((15, "registered this month"))
        elif age <= 90:
            reasons.append((8, "registered in the last 90 days"))
        elif age > 730:
            reasons.append((-10, "registered over two years ago"))
    if item.get("mail"):
        reasons.append((3, "can receive email"))
    if item["domain"].rsplit(".", 1)[-1] in RISKY_TLDS:
        reasons.append((5, "ending often used for abuse"))
    return sum(points for points, _ in reasons), [text for _, text in reasons]


def add(brand, found):
    """Take a scan's results. Verdicts already given are kept."""
    with LOCK:
        for row in found:
            item = DOMAINS.setdefault(row["domain"], {"domain": row["domain"], "brand": brand,
                                                      "found": today(), "verdict": "new"})
            item.update(kind=row["kind"], mail=row["mail"])
        save()


def add_new(found):
    """Newly registered names that use a brand. Never overwrites what a lookalike scan learned."""
    with LOCK:
        for brand, domain in found:
            DOMAINS.setdefault(domain, {"domain": domain, "brand": brand, "found": today(), "verdict": "new",
                                        "kind": "dictionary", "mail": None})
        save()


def decide(domain, verdict):
    with LOCK:
        if domain not in DOMAINS or verdict not in VERDICTS:
            return False
        item = DOMAINS[domain]
        item["verdict"] = verdict
        if verdict == "reported":
            item.setdefault("reported", today())
        else:
            item.pop("reported", None)
            item.pop("down", None)
        save()
        return True


def is_down(record, resolved):
    """Gone from the registry, suspended, or no longer resolving. Unsure counts as up."""
    if record == {}:
        return True
    held = any("hold" in s.lower() for s in (record or {}).get("status", []))
    return held or resolved is False


def enrich(limit=600, pause=1.0):
    """Look up registry records for new finds, and recheck the ones already reported."""
    with LOCK:
        todo = [d for d, i in DOMAINS.items() if "registered" not in i or i.get("reported")][:limit]
    for domain in todo:
        record = rdap(domain)
        with LOCK:
            item = DOMAINS[domain]
            if record:
                item.update(record)
            if item.get("reported"):
                if is_down(record, resolves(domain)):
                    item.setdefault("down", today())
                else:
                    item.pop("down", None)
        time.sleep(pause)
    with LOCK:
        save()


def stats(items):
    reported = [i for i in items if i.get("reported")]
    down = [i for i in reported if i.get("down")]
    days = [(date.fromisoformat(i["down"]) - date.fromisoformat(i["reported"])).days for i in down]
    return {"found": len(items), "suspicious": sum(i["verdict"] == "suspicious" for i in items),
            "reported": len(reported), "down": len(down),
            "days": statistics.median(days) if days else None}


def report_text(item):
    return (f"Subject: Suspected lookalike domain of {item['brand']}: {item['domain']}\n\n"
            f"Domain: {item['domain'].replace('.', '[.]')}\n"
            f"Resembles: {item['brand']}\n"
            f"Registered: {item.get('registered') or 'unknown'}\n"
            f"Registrar: {item.get('registrar') or 'unknown'}\n"
            f"Can receive email: {dict([(True, 'yes'), (False, 'no')]).get(item.get('mail'), 'not checked')}\n"
            f"First seen by me: {item['found']}\n\n"
            "What I observed: [describe the message, page or screenshot that makes this abusive]\n")


def buttons(domain, choices):
    return "".join(
        f'<form method="post" action="/decide"><input type="hidden" name="domain" value="{escape(domain)}">'
        f'<button name="verdict" value="{value}">{label}</button></form>' for value, label in choices)


def row(item, total, reasons):
    domain, verdict = item["domain"], item["verdict"]
    head = (f'<li><b>{escape(domain)}</b><small><em>{total}</em>{escape(item["brand"])} · '
            f'{escape(", ".join(reasons))}</small>')
    if verdict in ("new", "ignored"):
        choices = [("suspicious", "suspicious"), ("ignored", "not a scam")] if verdict == "new" else [("new", "undo")]
        return head + buttons(domain, choices) + "</li>"
    if verdict == "reported":
        state = f"down since {item['down']}" if item.get("down") else "still up"
        return head + f'<small>reported {escape(item["reported"])}, {escape(state)}</small>' + buttons(domain, [("new", "undo")]) + "</li>"
    links = [f'<a href="{url}" target="_blank" rel="noopener noreferrer">{label}</a>' for url, label in (
        ("https://safebrowsing.google.com/safebrowsing/report_phish/", "Google"),
        ("https://report.netcraft.com/", "Netcraft"),
        ("https://reportcyberandfraud.canada.ca/", "Anti-Fraud Centre"))]
    for address, label in ((item.get("abuse"), "registrar"), (BRAND_MAIL.get(item["brand"]), "brand")):
        if address:
            links.append(f'<a href="mailto:{urllib.parse.quote(address, safe="@")}">email {label}: {escape(address)}</a>')
    return (head + f'<details><summary>report</summary><pre>{escape(report_text(item))}</pre>'
            f'<nav>{"".join(links)}</nav></details>'
            + buttons(domain, [("reported", "I reported it"), ("new", "undo")]) + "</li>")


def page(style):
    with LOCK:
        items = [dict(i) for i in DOMAINS.values()]
    s = stats(items)
    scored = sorted(((i, *score(i)) for i in items), key=lambda t: -t[1])
    sections = []
    for title, verdict, limit in (("To report", "suspicious", 100), ("To review", "new", 40),
                                  ("Reported", "reported", 100), ("Not a scam", "ignored", 20)):
        chosen = [t for t in scored if t[0]["verdict"] == verdict]
        body = "<ul>" + "".join(row(*t) for t in chosen[:limit]) + "</ul>" if chosen else '<p class="empty">Nothing here.</p>'
        sections.append(f"<h2>{title} ({len(chosen)})</h2>{body}")
    days = "" if s["days"] is None else f", median {s['days']:g} days"
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>Lookalike watch</title>{style}<style>form{{display:inline}} button{{margin:.4rem .5rem 0 0;background:#18181b;"
            f"color:#e4e4e7;border:1px solid #3f3f46;border-radius:6px;padding:.25rem .7rem;cursor:pointer}} b{{font-weight:500;color:#fff;"
            f"overflow-wrap:anywhere}} pre{{white-space:pre-wrap;font-size:.8rem}}</style></head><body><main>"
            f"<h1>Lookalike watch</h1><small>{s['found']} found · {s['suspicious']} to report · {s['reported']} reported · "
            f"{s['down']} down{days}</small><nav><a href=\"/brief\">threat brief</a></nav>"
            '<p class="note">Addresses that resemble Canadian brands. A high score means look first, not that it is a scam. '
            "Do not visit them from your own device.</p>" + "".join(sections) + "</main></body></html>")
