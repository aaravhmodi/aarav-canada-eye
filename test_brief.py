import unittest
from datetime import datetime, timezone

import brief


class BriefTest(unittest.TestCase):
    def test_feed_keeps_only_web_links(self):
        raw = b"""<rss><channel>
          <item><title>Good &amp; real</title><link>https://example.org/a</link><pubDate>Mon, 21 Dec 2026 10:00:00 +0000</pubDate></item>
          <item><title>Bad</title><link>javascript:alert(1)</link></item></channel></rss>"""
        items = brief.parse_feed(raw, "x")
        self.assertEqual([i["title"] for i in items], ["Good & real"])
        self.assertEqual(items[0]["date"].day, 21)

    def test_atom_and_recent_exploited(self):
        raw = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Alert</title>
          <link href="https://example.org/b"/><updated>2026-12-24T15:39:41Z</updated></entry></feed>"""
        self.assertEqual(brief.parse_feed(raw, "x")[0]["url"], "https://example.org/b")
        data = b'{"vulnerabilities": [{"dateAdded": "2026-12-20"}, {"dateAdded": "2021-01-01"}]}'
        self.assertEqual(len(brief.exploited(data, datetime(2026, 12, 28, tzinfo=timezone.utc))), 1)

    def test_rcmp_tables(self):
        raw = b"""<table><tr><th>Year</th><th>Passed into circulation</th><th>Seized</th></tr>
          <tr><td>2025</td><td>42,204</td><td>154,622</td></tr></table>
          <table><tr><th>Province or territory</th><th>2024</th><th>2025</th></tr>
          <tr><th>Passed</th><th>Seized</th><th>Passed</th><th>Seized</th></tr>
          <tr><td>Alberta</td><td>1</td><td>2</td><td>3</td><td>4</td></tr></table>"""
        money = brief.counterfeit(raw)
        self.assertEqual(money["totals"], [(2025, 42204, 154622)])
        self.assertEqual(money["provinces"], [("Alberta", 3, 4)])

    def test_page_escapes_feed_text(self):
        state = dict(brief.STATE, news=[{"title": "<script>{{MONEY}}</script>", "url": "https://e.org/\"x",
                                         "date": None, "source": "s", "canada": True}])
        out = brief.page(state)
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;{{MONEY}}", out)


if __name__ == "__main__":
    unittest.main()
