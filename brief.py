"""
Canada threat brief: what to patch, what is being exploited, what police have published
lookalike web addresses of Canadian brands and how counterfeit currency is trending.
Standard library, plus dnstwist for the lookalike check.

    python brief.py            serve on :8094, refreshing every 30 minutes
    python brief.py --check    fetch every source once and print what came back

It republishes what official sources and news outlets say, with a link to each. It does
not search for, match or profile people. Police releases are held in memory only, so a
release that police take down leaves this page at the next refresh.
"""
import html
import json
import os
import re
import sys
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import newdomains
import scam

PORT = 8094
# Names this page may be opened by. Stops another website from driving the buttons.
HOSTS = set(os.environ.get("ALLOWED_HOSTS", "localhost:8094,127.0.0.1:8094").split(","))
REFRESH_SECONDS = 30 * 60
AGENT = "Mozilla/5.0 (compatible; threat-brief/1.0)"

CYBER_CENTRE = "https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en"
EXPLOITED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NEWS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "BetaKit": "https://betakit.com/tag/cybersecurity/feed/",
}
POLICE = {
    "Vancouver police": "https://vpd.ca/feed/",
    "Calgary police": "https://newsroom.calgary.ca/tagfeed/en/tags/police",
}
RCMP = ("https://rcmp.ca/en/forensic-science-and-identification-services/"
        "national-forensic-laboratory-services/statistics-pertaining-counterfeit-canadian-currency")

# Longer names only: short ones such as td.com match thousands of unrelated addresses.
BRANDS = ["interac.ca", "scotiabank.com", "desjardins.com", "rogers.com", "canadapost-postescanada.ca"]

CANADA = re.compile(
    r"\b(canada|canadian|ontario|quebec|alberta|british columbia|manitoba|saskatchewan|nova scotia|"
    r"new brunswick|newfoundland|toronto|montreal|vancouver|calgary|ottawa|waterloo|rcmp|cra|"
    r"rogers|telus|bell canada|rbc|scotiabank|cibc|bmo|td bank)\b", re.I)
APPEAL = re.compile(r"\b(wanted|warrant|seeking|appeal|help (to )?(identify|locate|find)|identify suspect)", re.I)


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read(8_000_000)


def plain(text):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", text or "")).split())


def parse_date(text):
    text = (text or "").strip()
    for parse in (parsedate_to_datetime, lambda t: datetime.fromisoformat(t.replace("Z", "+00:00"))):
        try:
            date = parse(text)
            return date if date.tzinfo else date.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            continue
    return None


def parse_feed(raw, source):
    """RSS or Atom into {title, url, date, text, source}. Only web links are kept."""
    atom = "{http://www.w3.org/2005/Atom}"
    root = ET.fromstring(raw)
    items = []
    for node in root.iter():
        if node.tag not in ("item", atom + "entry"):
            continue
        link = node.findtext("link")
        if not link:
            element = node.find(atom + "link")
            link = element.get("href") if element is not None else ""
        title = plain(node.findtext("title") or node.findtext(atom + "title"))
        if not title or not link.strip().startswith(("https://", "http://")):
            continue
        items.append({
            "title": title,
            "url": link.strip(),
            "date": parse_date(node.findtext("pubDate") or node.findtext(atom + "updated")),
            "text": plain(node.findtext("description") or node.findtext(atom + "summary"))[:600],
            "source": source,
        })
    return items


def newest(items):
    return sorted(items, key=lambda i: i["date"] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)


def exploited(raw, now, days=30):
    rows = json.loads(raw)["vulnerabilities"]
    since = (now - timedelta(days=days)).strftime("%Y-%m-%d")
    return sorted((r for r in rows if r["dateAdded"] >= since), key=lambda r: r["dateAdded"], reverse=True)


class Tables(HTMLParser):
    """Every table on a page as a list of rows of cell text."""

    def __init__(self):
        super().__init__()
        self.tables, self.cell = [], None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.tables.append([])
        elif tag == "tr" and self.tables:
            self.tables[-1].append([])
        elif tag in ("td", "th") and self.tables and self.tables[-1]:
            self.cell = []

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.cell is not None:
            self.tables[-1][-1].append(" ".join("".join(self.cell).split()))
            self.cell = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)


def number(text):
    digits = text.replace(",", "")
    return int(digits) if digits.isdigit() else None


def counterfeit(raw):
    """National totals by year, and the latest year by province, from the RCMP tables."""
    parser = Tables()
    parser.feed(raw.decode("utf-8", "replace"))
    totals, provinces, year = [], [], None
    for table in parser.tables:
        header = " ".join(" ".join(row) for row in table[:2]).lower()
        if "province" in header:
            years = [c for c in table[0] if re.fullmatch(r"20\d\d", c)]
            year = max(years, default=None)
            for row in table[2:]:
                values = [number(c) for c in row[1:]]
                if year and len(values) == len(years) * 2 and None not in values and row[0].lower() not in ("total", "canada"):
                    at = years.index(year) * 2
                    provinces.append((row[0], values[at], values[at + 1]))
        elif not totals and "passed" in header and "seized" in header and "$" not in header:
            for row in table:
                if len(row) == 3 and re.fullmatch(r"20\d\d", row[0]) and None not in (number(row[1]), number(row[2])):
                    totals.append((int(row[0]), number(row[1]), number(row[2])))
    if not totals:
        raise ValueError("the RCMP page has changed shape")
    return {"totals": sorted(totals, reverse=True)[:6],
            "provinces": sorted(provinces, key=lambda p: -p[1])[:8], "year": year}


def lookalikes(brand, scan):
    """Registered addresses that resemble a brand's. Ones on the brand's own name servers
    are left out, since the brand most likely registered those itself."""
    found = scan(brand)
    own = set()
    for row in found:
        if row.get("fuzzer") == "*original":
            own = set(row.get("dns_ns", []))
    out = []
    for row in found:
        if row.get("fuzzer") != "*original" and not own & set(row.get("dns_ns", [])):
            out.append({"domain": row["domain"], "kind": row["fuzzer"],
                        "mail": any(mx and not mx.startswith("!") for mx in row.get("dns_mx", []))})
    return sorted(out, key=lambda r: (not r["mail"], r["domain"]))


def dnstwist_scan(brand):
    import dnstwist  # only the running service needs it
    return dnstwist.run(domain=brand, registered=True, format="null", threads=8)


def watch_brands():
    while True:
        try:
            found = newdomains.scan()
            scam.add_new(found)
            scam.enrich()
            print(f"new registrations: {len(found)} matches", flush=True)
        except Exception as error:
            print(f"new registrations: {error}", flush=True)
        for brand in BRANDS:
            try:
                STATE["lookalikes"][brand] = lookalikes(brand, dnstwist_scan)
                scam.add(brand, STATE["lookalikes"][brand])
                print(f"{brand}: {len(STATE['lookalikes'][brand])} lookalikes", flush=True)
            except Exception as error:
                print(f"{brand}: {error}", flush=True)
        scam.enrich()
        time.sleep(24 * 60 * 60)


# ── collecting ───────────────────────────────────────────────────────────────

STATE = {"updated": None, "alerts": [], "exploited": [], "news": [], "police": [], "money": None, "problems": [], "lookalikes": {}}


def refresh():
    problems = []

    def attempt(name, work, fallback):
        try:
            return work()
        except Exception as error:  # one dead source must not take the page down
            problems.append(name)
            print(f"{name}: {error}", flush=True)
            return fallback

    now = datetime.now(timezone.utc)
    alerts = attempt("Cyber Centre", lambda: newest(parse_feed(fetch(CYBER_CENTRE), "Cyber Centre"))[:15], STATE["alerts"])
    kev = attempt("CISA", lambda: exploited(fetch(EXPLOITED), now), STATE["exploited"])
    news = []
    for name, url in NEWS.items():
        news += attempt(name, lambda: parse_feed(fetch(url), name),
                        [i for i in STATE["news"] if i["source"] == name])
    week = now - timedelta(days=14)
    news = [i for i in news if i["date"] and i["date"] >= week]
    for item in news:
        item["canada"] = bool(CANADA.search(item["title"] + " " + item["text"]))
    news = sorted(newest(news), key=lambda i: not i["canada"])[:25]
    # No fallback for police: an old copy could show an appeal that has been withdrawn.
    police = []
    for name, url in POLICE.items():
        police += newest(attempt(name, lambda: parse_feed(fetch(url), name), []))[:10]
    for item in police:
        item["appeal"] = bool(APPEAL.search(item["title"]))
    police = sorted(newest(police), key=lambda i: not i["appeal"])
    money = attempt("RCMP", lambda: counterfeit(fetch(RCMP)), STATE["money"])

    STATE.update(updated=now, alerts=alerts, exploited=kev, news=news, police=police, money=money, problems=problems)


# ── page ─────────────────────────────────────────────────────────────────────

def e(value):
    return html.escape(str(value), quote=True)


def day(date):
    return date.strftime("%b %d").replace(" 0", " ") if date else ""


def rows(items, tag=None):
    if not items:
        return '<p class="empty">Nothing to show right now.</p>'
    out = []
    for i in items:
        mark = f'<em>{e(tag[1])}</em>' if tag and i.get(tag[0]) else ""
        out.append(f'<li><a href="{e(i["url"])}" target="_blank" rel="noopener noreferrer">{e(i["title"])}</a>'
                   f'<small>{mark}{e(i["source"])} · {e(day(i["date"]))}</small></li>')
    return "<ul>" + "".join(out) + "</ul>"


def exploited_rows(items):
    if not items:
        return '<p class="empty">Nothing added in the last 30 days.</p>'
    out = []
    for r in items:
        ransom = "<em>used by ransomware</em>" if r.get("knownRansomwareCampaignUse") == "Known" else ""
        out.append(f'<li><a href="https://nvd.nist.gov/vuln/detail/{e(r["cveID"])}" target="_blank" rel="noopener noreferrer">'
                   f'{e(r["vendorProject"])} {e(r["product"])}</a><p>{e(r["vulnerabilityName"])}</p>'
                   f'<small>{ransom}{e(r["cveID"])} · added {e(r["dateAdded"])}</small></li>')
    return "<ul>" + "".join(out) + "</ul>"


def money_tables(money):
    if not money:
        return '<p class="empty">The RCMP figures could not be read.</p>'
    totals = "".join(f"<tr><td>{y}</td><td>{p:,}</td><td>{s:,}</td></tr>" for y, p, s in money["totals"])
    provinces = "".join(f"<tr><td>{e(n)}</td><td>{p:,}</td><td>{s:,}</td></tr>" for n, p, s in money["provinces"])
    head = "<tr><th>{}</th><th>passed</th><th>seized</th></tr>"
    return (f"<table>{head.format('year')}{totals}</table>"
            f"<table>{head.format(e(money['year']) + ' by province')}{provinces}</table>"
            f'<p class="empty">Source: <a href="{e(RCMP)}" target="_blank" rel="noopener noreferrer">RCMP</a></p>')


def lookalike_rows(found):
    if not found:
        return '<p class="empty">The first check is still running. It takes several minutes.</p>'
    out = []
    # Copy first: the scanning thread adds brands while pages are being served.
    for brand, items in list(found.items()):
        # Deliberately not links: some of these may be malicious.
        shown = "".join(f'<li>{e(r["domain"])}<small>{"<em>can receive email</em>" if r["mail"] else ""}{e(r["kind"])}</small></li>'
                        for r in items[:15])
        out.append(f"<details><summary>{e(brand)}: {len(items)} registered lookalikes</summary><ul>{shown}</ul></details>")
    return "".join(out)


def page(state):
    template = (Path(__file__).parent / "template.html").read_text(encoding="utf-8")
    updated = state["updated"].strftime("%Y-%m-%d %H:%M UTC") if state["updated"] else "collecting, refresh in a minute"
    problems = f'Could not reach: {", ".join(state["problems"])}.' if state["problems"] else ""
    values = {
        "UPDATED": e(updated), "PROBLEMS": e(problems),
        "ALERTS": rows(state["alerts"]), "EXPLOITED": exploited_rows(state["exploited"]),
        "NEWS": rows(state["news"], ("canada", "Canada")),
        "POLICE": rows(state["police"], ("appeal", "appeal")),
        "MONEY": money_tables(state["money"]),
        "LOOKALIKES": lookalike_rows(state["lookalikes"]),
    }
    # One pass, so text from a feed that looks like a placeholder is never expanded.
    return re.sub(r"\{\{([A-Z]+)\}\}", lambda match: values[match[1]], template)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body, kind = json.dumps({"ok": True}).encode(), "application/json"
        elif self.path == "/":
            style = re.search(r"<style>.*</style>", (Path(__file__).parent / "template.html").read_text(encoding="utf-8"), re.S)[0]
            body, kind = scam.page(style).encode(), "text/html; charset=utf-8"
        elif self.path == "/brief":
            body, kind = page(STATE).encode(), "text/html; charset=utf-8"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
        self.send_header("Referrer-Policy", "same-origin")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        host = self.headers.get("Host", "")
        if self.path != "/decide" or host not in HOSTS or self.headers.get("Origin") != f"http://{host}":
            self.send_error(403)
            return
        length = min(int(self.headers.get("Content-Length") or 0), 2000)
        form = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode("utf-8", "replace")))
        if not scam.decide(form.get("domain", ""), form.get("verdict", "")):
            self.send_error(400)
            return
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def log_message(self, *args):
        pass


def keep_fresh():
    while True:
        refresh()
        time.sleep(REFRESH_SECONDS)


if __name__ == "__main__":
    if "--check" in sys.argv:
        refresh()
        money = STATE["money"] or {}
        print({k: len(STATE[k]) for k in ("alerts", "exploited", "news", "police")},
              "counterfeit years:", len(money.get("totals", [])), "provinces:", len(money.get("provinces", [])),
              "problems:", STATE["problems"])
    else:
        scam.load()
        threading.Thread(target=keep_fresh, daemon=True).start()
        threading.Thread(target=watch_brands, daemon=True).start()
        ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
