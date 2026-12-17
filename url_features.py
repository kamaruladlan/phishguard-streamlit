"""Lexical feature extraction for phishing URL detection (BICS 2303 Group 4).
The same function is used in the notebook (training) and in app.py (prediction)."""
import math
import re
from collections import Counter
from urllib.parse import urlparse

SUSPICIOUS_WORDS = ["login", "signin", "verify", "account", "update", "secure", "bank",
                    "confirm", "password", "webscr", "ebayisapi", "wallet", "free",
                    "lucky", "bonus", "suspend", "unlock", "billing"]
SHORTENERS = ["bit.ly", "goo.gl", "tinyurl.com", "ow.ly", "t.co", "is.gd", "buff.ly",
              "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "s.id", "rb.gy"]

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "query_length", "num_dots",
    "num_hyphens", "num_underscores", "num_slashes", "num_at", "num_question",
    "num_equals", "num_ampersand", "num_percent", "num_digits", "digit_ratio",
    "letter_ratio", "num_subdomains", "tld_length", "has_ip", "is_https",
    "has_port", "has_double_slash_redirect", "is_shortener",
    "num_suspicious_words", "url_entropy",
]


def _entropy(text):
    """Shannon entropy of the characters: random-looking strings score higher."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def extract_features(url):
    """Return a dict of 25 numeric features computed only from the URL text."""
    url = str(url).strip()
    # urlparse needs a scheme to find the hostname
    parsed = urlparse(url if re.match(r"^[a-zA-Z]+://", url) else "http://" + url)
    host = (parsed.hostname or "").lower()
    path, query = parsed.path, parsed.query
    low = url.lower()
    n = max(len(url), 1)
    labels = [p for p in host.split(".") if p]
    has_ip = int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host)))
    try:
        has_port = int(parsed.port is not None)
    except ValueError:
        has_port = 1
    after_scheme = url.split("://", 1)[-1]
    return {
        "url_length": len(url),
        "hostname_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_at": url.count("@"),
        "num_question": url.count("?"),
        "num_equals": url.count("="),
        "num_ampersand": url.count("&"),
        "num_percent": url.count("%"),
        "num_digits": sum(ch.isdigit() for ch in url),
        "digit_ratio": sum(ch.isdigit() for ch in url) / n,
        "letter_ratio": sum(ch.isalpha() for ch in url) / n,
        "num_subdomains": 0 if has_ip else max(len(labels) - 2, 0),
        "tld_length": 0 if (has_ip or not labels) else len(labels[-1]),
        "has_ip": has_ip,
        "is_https": int(low.startswith("https://")),
        "has_port": has_port,
        "has_double_slash_redirect": int("//" in after_scheme),
        "is_shortener": int(any(host == s or host.endswith("." + s) for s in SHORTENERS)),
        "num_suspicious_words": sum(w in low for w in SUSPICIOUS_WORDS),
        "url_entropy": _entropy(url),
    }
