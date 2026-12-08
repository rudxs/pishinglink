"""Unit tests:  python3 -m unittest discover tests"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detector import analyze, parse, InvalidURLError  # noqa: E402


def flagged(url):
    return {c["id"] for c in analyze(url)["checks"] if c["flagged"]}


class ParsingTests(unittest.TestCase):
    def test_adds_scheme(self):
        p = parse("example.com/page")
        self.assertEqual(p["scheme"], "http")
        self.assertFalse(p["scheme_given"])

    def test_registered_domain_multi_part_suffix(self):
        p = parse("https://www.irctc.co.in/nget")
        self.assertEqual(p["registered_domain"], "irctc.co.in")
        self.assertEqual(p["subdomain"], "www")

    def test_rejects_empty_and_bad_input(self):
        for bad in ["", "   ", "not a url", "ftp://files.example.com", "http://"]:
            with self.assertRaises(InvalidURLError):
                analyze(bad)


class CheckTests(unittest.TestCase):
    def test_https_safe(self):
        self.assertEqual(analyze("https://www.google.com")["verdict"], "Potentially Safe")

    def test_http_flagged(self):
        self.assertIn("https", flagged("http://example.com"))

    def test_ip_host(self):
        self.assertIn("ip_host", flagged("http://192.168.1.10/login"))

    def test_at_symbol(self):
        self.assertIn("at_symbol", flagged("http://google.com@evil.cf/"))

    def test_brand_impersonation(self):
        self.assertIn("brand", flagged("http://paypal-secure.tk/"))
        self.assertNotIn("brand", flagged("https://www.paypal.com/signin"))
        self.assertNotIn("brand", flagged("https://purchase-portal.com/"))

    def test_shortener(self):
        self.assertIn("shortener", flagged("https://bit.ly/abc"))

    def test_punycode(self):
        self.assertIn("punycode", flagged("http://xn--pypal-4ve.com"))

    def test_suspicious_tld(self):
        self.assertIn("tld", flagged("https://example.xyz"))

    def test_long_url(self):
        self.assertIn("url_length", flagged("https://example.com/" + "a" * 80))

    def test_score_capped(self):
        r = analyze("http://secure-paypal-login.verify.account.update.tk:8080//@x/%41%41%41%41")
        self.assertLessEqual(r["score"], 100)
        self.assertEqual(r["risk_level"], "High")

    def test_phishing_classified_suspicious(self):
        self.assertEqual(analyze("http://paypal-secure-login.tk/verify/account")["verdict"], "Suspicious")


if __name__ == "__main__":
    unittest.main()
