"""
Phishing URL Detection System - core analysis engine.

A rule-based (heuristic) detector. Each URL is broken into its parts and run
through a set of independent checks grouped into four categories:

    Protocol   - HTTPS usage, non-standard ports
    Domain     - IP hosts, domain length, hyphens, subdomains, TLD, punycode,
                 shorteners, brand impersonation
    Structure  - overall URL length, '@' symbol, '//' redirects, encoding
    Content    - suspicious keywords in host and path

Every failed check adds risk points. The total (capped at 100) is the risk
score; a score at or above SUSPICIOUS_THRESHOLD classifies the URL as
"Suspicious", otherwise it is "Potentially Safe".

Usage (command line):
    python3 detector.py "http://paypal-secure-login.tk/verify"
"""

import ipaddress
import json
import re
import sys
from urllib.parse import urlsplit, unquote

SUSPICIOUS_THRESHOLD = 30   # score >= this  -> Suspicious
HIGH_RISK_THRESHOLD = 60    # score >= this  -> Suspicious (high risk)

# Second-level labels that sit under a country code (example.co.uk, site.co.in)
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "org.in", "ac.in", "gov.in",
    "net.in", "edu.in", "nic.in", "com.au", "net.au", "org.au", "co.nz",
    "co.jp", "co.za", "com.br", "com.cn", "com.sg", "com.my", "com.mx",
}

# Free / cheap TLDs that appear disproportionately in phishing feeds
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov", "click", "link",
    "work", "country", "kim", "loan", "review", "men", "date", "racing",
    "download", "stream", "gdn", "bid", "win", "party", "rest", "cam", "icu",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bitly.com", "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc",
    "rb.gy", "s.id", "t.ly",
}

SUSPICIOUS_KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "logon", "verify", "verification",
    "account", "update", "secure", "security", "banking", "confirm",
    "password", "passwd", "wallet", "suspend", "suspended", "unlock",
    "billing", "invoice", "webscr", "authenticate", "validation", "recover",
    "free", "bonus", "prize", "winner", "lucky", "gift", "claim", "urgent",
]

# Brand name -> registered domains that legitimately belong to it
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "google": {"google.com", "google.co.in", "googleusercontent.com", "youtube.com", "gmail.com"},
    "gmail": {"gmail.com", "google.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com", "office.com"},
    "office365": {"office.com", "microsoft.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "ebay": {"ebay.com", "ebay.in", "ebay.co.uk"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "hdfc": {"hdfcbank.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "icicibank": {"icicibank.com"},
    "onlinesbi": {"onlinesbi.sbi", "sbi.co.in"},
    "paytm": {"paytm.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
}

CATEGORIES = ["Protocol", "Domain", "Structure", "Content"]


class InvalidURLError(ValueError):
    """Raised when the input cannot be parsed as a web URL."""


# --------------------------------------------------------------------------- #
# URL parsing
# --------------------------------------------------------------------------- #
def normalize(raw):
    """Trim the input and add a scheme when the user left it out."""
    if raw is None:
        raise InvalidURLError("Please enter a URL.")
    url = raw.strip()
    if not url:
        raise InvalidURLError("Please enter a URL.")
    if " " in url:
        raise InvalidURLError("A URL cannot contain spaces.")
    scheme_given = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))
    if not scheme_given:
        url = "http://" + url
    return url, scheme_given


def registered_domain(host):
    """Return (registered_domain, tld, subdomain) for a hostname."""
    labels = [l for l in host.split(".") if l]
    if len(labels) < 2:
        return host, "", ""
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
        reg = ".".join(labels[-3:])
        sub = ".".join(labels[:-3])
        tld = last_two
    else:
        reg = last_two
        sub = ".".join(labels[:-2])
        tld = labels[-1]
    return reg, tld, sub


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        pass
    # Hex / decimal encoded IPv4 such as 0x7f000001 or 3232235777
    return bool(re.fullmatch(r"0x[0-9a-f]{8}|\d{8,10}", host))


def parse(raw):
    """Split a URL into the parts the checks need."""
    url, scheme_given = normalize(raw)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError("Could not parse URL: {}".format(exc))
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidURLError("Only http:// and https:// URLs can be analysed.")
    host = (parts.hostname or "").lower()
    if not host or ("." not in host and not is_ip(host) and host != "localhost"):
        raise InvalidURLError("The URL has no valid domain name.")

    ip_host = is_ip(host)
    if ip_host:
        reg, tld, sub = host, "", ""
    else:
        reg, tld, sub = registered_domain(host)

    return {
        "input": raw.strip(),
        "url": url,
        "scheme": scheme,
        "scheme_given": scheme_given,
        "hostname": host,
        "registered_domain": reg,
        "tld": tld,
        "subdomain": sub,
        "subdomain_count": len([s for s in sub.split(".") if s]),
        "port": port,
        "path": parts.path or "/",
        "query": parts.query,
        "fragment": parts.fragment,
        "netloc": parts.netloc,
        "length": len(url),
        "is_ip": ip_host,
    }


# --------------------------------------------------------------------------- #
# Checks - each returns (flagged: bool, points: int, detail: str)
# --------------------------------------------------------------------------- #
def check_https(p):
    if p["scheme"] == "https":
        return False, 0, "Connection uses HTTPS (encrypted)."
    if not p["scheme_given"]:
        return True, 15, "No protocol given - HTTPS could not be confirmed."
    return True, 15, "Uses plain HTTP - data is sent unencrypted."


def check_port(p):
    port = p["port"]
    if port is None or port in (80, 443):
        return False, 0, "Standard port."
    return True, 10, "Non-standard port :{} is used.".format(port)


def check_ip(p):
    if p["is_ip"]:
        return True, 25, "Host is a raw IP address instead of a domain name."
    return False, 0, "Host is a domain name."


def check_domain_length(p):
    n = len(p["hostname"])
    if n > 30:
        return True, 10, "Domain is unusually long ({} characters, limit 30).".format(n)
    return False, 0, "Domain length is normal ({} characters).".format(n)


def check_hyphens(p):
    if p["is_ip"]:
        return False, 0, "Not applicable to IP hosts."
    count = p["hostname"].count("-")
    if count >= 2:
        return True, 10, "Domain contains {} hyphens (e.g. secure-login-bank).".format(count)
    if count == 1:
        return True, 5, "Domain contains a hyphen."
    return False, 0, "No hyphens in domain."


def check_subdomains(p):
    c = p["subdomain_count"]
    if c >= 3:
        return True, 10, "{} subdomain levels - a common trick to hide the real domain.".format(c)
    return False, 0, "{} subdomain level(s).".format(c)


def check_tld(p):
    tld = p["tld"].split(".")[-1] if p["tld"] else ""
    if tld in SUSPICIOUS_TLDS:
        return True, 15, "Top-level domain .{} is frequently abused.".format(tld)
    return False, 0, "TLD .{} is not on the high-risk list.".format(tld) if tld else "No TLD (IP host)."


def check_shortener(p):
    if p["registered_domain"] in URL_SHORTENERS or p["hostname"] in URL_SHORTENERS:
        return True, 15, "URL shortener hides the real destination."
    return False, 0, "Not a known URL shortener."


def check_punycode(p):
    if "xn--" in p["hostname"]:
        return True, 15, "Punycode (xn--) domain - may imitate a real name with look-alike letters."
    return False, 0, "No punycode / look-alike characters."


def check_digits_in_domain(p):
    if p["is_ip"]:
        return False, 0, "Not applicable to IP hosts."
    name = p["registered_domain"].split(".")[0]
    digits = sum(ch.isdigit() for ch in name)
    if digits >= 3 or re.search(r"[a-z]\d[a-z]", name):
        return True, 5, "Digits mixed into the domain name ('{}').".format(name)
    return False, 0, "No suspicious digits in domain name."


def check_brand(p):
    if p["is_ip"]:
        host_tokens = ""
    else:
        host_tokens = p["hostname"].replace("-", ".").replace("_", ".")
    path = unquote(p["path"]).lower()
    reg = p["registered_domain"]
    for brand, official in BRANDS.items():
        if reg in official:
            continue
        # label must START with the brand, so "purchase" does not match "chase"
        in_host = any(label.startswith(brand) for label in host_tokens.split(".")) if host_tokens else False
        if in_host:
            return True, 25, "Brand '{}' appears in the domain, but the site is not {}.".format(
                brand, sorted(official)[0])
        if re.search(r"(^|[^a-z]){}([^a-z]|$)".format(brand), path):
            if any(k in path for k in ("login", "signin", "verify", "account", "secure", "update")):
                return True, 15, "Brand '{}' used in the path of an unrelated site with a login-style page.".format(brand)
    return False, 0, "No brand impersonation detected."


def check_url_length(p):
    n = p["length"]
    if n > 75:
        return True, 10, "URL is very long ({} characters, limit 75).".format(n)
    if n >= 54:
        return True, 5, "URL is moderately long ({} characters).".format(n)
    return False, 0, "URL length is normal ({} characters).".format(n)


def check_at_symbol(p):
    if "@" in p["netloc"] or "@" in p["path"]:
        return True, 20, "'@' symbol found - the browser ignores everything before it."
    return False, 0, "No '@' symbol."


def check_double_slash(p):
    if "//" in p["path"]:
        return True, 10, "'//' inside the path suggests a hidden redirect."
    return False, 0, "No redirect pattern ('//') in path."


def check_encoding(p):
    count = p["url"].count("%")
    if count >= 4:
        return True, 5, "Heavy percent-encoding ({} sequences) may hide text.".format(count)
    return False, 0, "Little or no percent-encoding."


def check_http_token(p):
    host = p["hostname"]
    if "http" in host:
        return True, 10, "The word 'http/https' is part of the domain name."
    return False, 0, "No protocol words inside the domain."


def check_keywords(p):
    text = (p["hostname"] + " " + unquote(p["path"]) + " " + unquote(p["query"])).lower()
    found = []
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in text and not any(kw in f for f in found):
            found.append(kw)
    if found:
        points = min(len(found) * 5, 20)
        return True, points, "Suspicious words found: {}.".format(", ".join(found))
    return False, 0, "No suspicious keywords."


CHECKS = [
    # id, name, category, function
    ("https", "HTTPS protocol", "Protocol", check_https),
    ("port", "Standard port", "Protocol", check_port),
    ("ip_host", "IP address as host", "Domain", check_ip),
    ("domain_length", "Domain length", "Domain", check_domain_length),
    ("hyphens", "Hyphens in domain", "Domain", check_hyphens),
    ("subdomains", "Subdomain depth", "Domain", check_subdomains),
    ("tld", "Risky top-level domain", "Domain", check_tld),
    ("shortener", "URL shortener", "Domain", check_shortener),
    ("punycode", "Punycode / look-alike", "Domain", check_punycode),
    ("digits", "Digits in domain", "Domain", check_digits_in_domain),
    ("brand", "Brand impersonation", "Domain", check_brand),
    ("url_length", "URL length", "Structure", check_url_length),
    ("at_symbol", "'@' symbol", "Structure", check_at_symbol),
    ("redirect", "'//' redirect", "Structure", check_double_slash),
    ("encoding", "Percent-encoding", "Structure", check_encoding),
    ("http_token", "Protocol word in domain", "Structure", check_http_token),
    ("keywords", "Suspicious keywords", "Content", check_keywords),
]


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #
def classify(score):
    if score >= HIGH_RISK_THRESHOLD:
        return "Suspicious", "High"
    if score >= SUSPICIOUS_THRESHOLD:
        return "Suspicious", "Medium"
    return "Potentially Safe", "Low"


def analyze(raw_url):
    """Analyse one URL and return a JSON-serialisable report."""
    p = parse(raw_url)
    results = []
    total = 0
    for cid, name, category, fn in CHECKS:
        flagged, points, detail = fn(p)
        total += points
        results.append({
            "id": cid,
            "name": name,
            "category": category,
            "flagged": flagged,
            "points": points,
            "detail": detail,
        })
    score = min(total, 100)
    verdict, risk = classify(score)
    flagged = [r for r in results if r["flagged"]]
    return {
        "url": p["input"],
        "normalized_url": p["url"],
        "verdict": verdict,
        "risk_level": risk,
        "score": score,
        "threshold": SUSPICIOUS_THRESHOLD,
        "flagged_count": len(flagged),
        "check_count": len(results),
        "top_reasons": [r["detail"] for r in sorted(flagged, key=lambda r: -r["points"])[:3]],
        "parts": {
            "scheme": p["scheme"],
            "hostname": p["hostname"],
            "registered_domain": p["registered_domain"],
            "tld": p["tld"],
            "subdomain": p["subdomain"] or "-",
            "port": p["port"] or ("443" if p["scheme"] == "https" else "80"),
            "path": p["path"],
            "query": p["query"] or "-",
            "length": p["length"],
        },
        "checks": results,
    }


def _print_report(report):
    bar = "=" * 64
    print(bar)
    print(" URL      : {}".format(report["url"]))
    print(" Verdict  : {}  (risk {}, score {}/100)".format(
        report["verdict"].upper(), report["risk_level"], report["score"]))
    print(bar)
    for c in report["checks"]:
        mark = "[!]" if c["flagged"] else "[ok]"
        pts = "+{:>2}".format(c["points"]) if c["flagged"] else "   "
        print(" {:<5}{} {:<26} {}".format(mark, pts, c["name"], c["detail"]))
    print(bar)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 detector.py <url> [--json]")
        sys.exit(1)
    try:
        rep = analyze(sys.argv[1])
    except InvalidURLError as err:
        print("Error: {}".format(err))
        sys.exit(2)
    if "--json" in sys.argv:
        print(json.dumps(rep, indent=2))
    else:
        _print_report(rep)
