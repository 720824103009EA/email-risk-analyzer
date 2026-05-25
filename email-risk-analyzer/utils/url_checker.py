"""
url_checker.py
--------------
Extracts URLs from email text and flags risky ones.

Detects:
  * shortened URLs (bit.ly, tinyurl, t.co, etc.)
  * IP-address URLs (http://192.168.0.1/login)
  * suspicious / look-alike domains (paypa1.com, g00gle.com)
  * non-HTTPS login pages
  * unusual TLDs commonly abused for phishing (.zip, .mov, .top, .xyz, .click, .country)
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import List, Dict

try:
    import tldextract  # type: ignore
    _HAS_TLDEXTRACT = True
except Exception:
    _HAS_TLDEXTRACT = False


URL_REGEX = re.compile(
    r"\b((?:https?://|www\.)[^\s<>\"')]+)",
    flags=re.IGNORECASE,
)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "shorturl.at", "rebrand.ly", "cutt.ly",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "country", "kim", "work",
    "support", "loan", "men", "gq", "tk", "ml", "cf",
}

# Common brand spellings often spoofed
BRANDS = ["paypal", "google", "microsoft", "apple", "amazon", "facebook",
          "netflix", "bank", "chase", "wellsfargo", "instagram", "linkedin"]


@dataclass
class UrlFinding:
    url: str
    reasons: List[str] = field(default_factory=list)


@dataclass
class UrlReport:
    urls: List[UrlFinding] = field(default_factory=list)
    score: int = 0

    def to_dict(self) -> Dict:
        return {
            "urls": [{"url": u.url, "reasons": u.reasons} for u in self.urls],
            "score": self.score,
        }


def _extract_domain(url: str) -> str:
    if _HAS_TLDEXTRACT:
        ext = tldextract.extract(url)
        return ".".join(p for p in [ext.domain, ext.suffix] if p)
    # fallback: strip scheme and take host
    host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE)
    host = host.split("/")[0]
    return host.lower()


def _looks_like_brand_typosquat(domain: str) -> List[str]:
    reasons = []
    d = domain.lower()
    for brand in BRANDS:
        if brand in d and not d.startswith(brand + "."):
            # e.g. "paypal" appears but the registered domain isn't paypal.com
            if not d.split(".")[0] == brand:
                reasons.append(f"Possible {brand} look-alike domain")
                break
        # crude character-substitution check (0/o, 1/l)
        for needle in [brand.replace("o", "0"), brand.replace("l", "1"),
                       brand.replace("i", "1"), brand.replace("a", "@")]:
            if needle != brand and needle in d:
                reasons.append(f"Character-substitution of '{brand}'")
                break
    return reasons


def check_urls(text: str) -> UrlReport:
    """Scan text for URLs and produce per-URL reasons + total score."""
    report = UrlReport()
    if not text:
        return report

    seen = set()
    for match in URL_REGEX.finditer(text):
        raw = match.group(1).rstrip(".,);:")
        if raw in seen:
            continue
        seen.add(raw)

        reasons: List[str] = []
        url_l = raw.lower()
        domain = _extract_domain(url_l)
        host_only = re.sub(r"^https?://", "", url_l).split("/")[0]

        # 1. shorteners
        if any(host_only.endswith(s) for s in SHORTENERS):
            reasons.append("Shortened URL")

        # 2. IP-based URL
        if re.match(r"^https?://(\d{1,3}\.){3}\d{1,3}", url_l):
            reasons.append("IP address used instead of domain name")

        # 3. non-HTTPS
        if url_l.startswith("http://"):
            reasons.append("Non-HTTPS link")

        # 4. suspicious TLD
        tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
        if tld in SUSPICIOUS_TLDS:
            reasons.append(f"Suspicious TLD .{tld}")

        # 5. excessive subdomains (e.g. secure.login.update.paypal.com.evil.ru)
        if host_only.count(".") >= 4:
            reasons.append("Unusually deep subdomain chain")

        # 6. brand spoof
        reasons.extend(_looks_like_brand_typosquat(domain))

        # 7. login keyword in path with non-brand domain
        if "login" in url_l or "verify" in url_l or "secure" in url_l:
            if not any(b in domain for b in BRANDS):
                reasons.append("Login/verify path on non-brand domain")

        if reasons:
            report.urls.append(UrlFinding(url=raw, reasons=reasons))
        else:
            report.urls.append(UrlFinding(url=raw, reasons=[]))

    risky = [u for u in report.urls if u.reasons]
    # +15 per risky URL, capped at 30 from this module
    report.score = min(30, 15 * len(risky))
    return report
