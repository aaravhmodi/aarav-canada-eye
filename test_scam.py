import tempfile
import unittest
from datetime import date
from pathlib import Path

import newdomains
import scam


class ScamTest(unittest.TestCase):
    def setUp(self):
        scam.DATA = Path(tempfile.mkdtemp()) / "domains.json"
        scam.DOMAINS.clear()

    def test_newer_and_closer_scores_higher(self):
        new = scam.score({"domain": "x.top", "kind": "homoglyph", "registered": "2026-12-26", "mail": True}, date(2026, 12, 28))
        old = scam.score({"domain": "x.com", "kind": "omission", "registered": "2001-01-01"}, date(2026, 12, 28))
        self.assertEqual((new[0], old[0]), (58, 10))

    def test_rdap_finds_the_registrar_abuse_address(self):
        record = {"status": ["client hold"], "events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}],
                  "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Reg Co"]]],
                                "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@reg.example"]]]}]}]}
        out = scam.parse_rdap(record)
        self.assertEqual((out["registered"], out["registrar"], out["abuse"]), ("2026-12-01", "Reg Co", "abuse@reg.example"))

    def test_verdicts_survive_a_rescan_and_escape(self):
        row = {"domain": '<b>"x.ca', "kind": "omission", "mail": False}
        scam.add("interac.ca", [row])
        self.assertTrue(scam.decide(row["domain"], "suspicious"))
        scam.add("interac.ca", [row])
        self.assertEqual(scam.DOMAINS[row["domain"]]["verdict"], "suspicious")
        self.assertNotIn('<b>"x', scam.page(""))
        self.assertFalse(scam.decide("unknown.ca", "reported"))

    def test_brand_names_in_new_registrations(self):
        lines = ["# comment", "interac-refund.top", "interactive-media.com", "rbc-secure.com", "rbclub.com",
                 "nova-scotia-online.ca", "scotiabank.com", "mycanadapost.help"]
        self.assertEqual([d for _, d in newdomains.matches(lines)],
                         ["interac-refund.top", "rbc-secure.com", "mycanadapost.help"])

    def test_unsure_is_not_down(self):
        self.assertFalse(scam.is_down(None, None))
        self.assertTrue(scam.is_down({}, True))
        self.assertTrue(scam.is_down({"status": ["server hold"]}, True))
        self.assertTrue(scam.is_down(None, False))


if __name__ == "__main__":
    unittest.main()
