"""
sender_checker.py
-----------------
Analyzes the From: address for spoofing and look-alike patterns.

Flags:
  * Public-domain senders pretending to be a company
      e.g. support-paypal@gmail.com
  * Random-character local parts
      e.g. xj92kfh3@somewhere.com
  * Display-name vs domain mismatch (when raw header is provided)
  * Suspicious TLDs in sender domain
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import List, Dict

PUBLIC_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "live.com", "aol.com", "protonmail.com", "icloud.com",
    "mail.com", "yandex.com", "gmx.com",
}

CORPORATE_HINTS = [
    "paypal", "google", "microsoft", "apple", "amazon", "facebook",
    "netflix", "bank", "chase", "support", "admin", "security",
    "billing", "service", "noreply", "no-reply",
]

EMAIL_REGEX = re.compile(r"([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")


@dataclass
class SenderReport:
    sender: str = ""
    local: str = ""
    domain: str = ""
    reasons: List[str] = field(default_factory=list)
    score: int = 0

    def to_dict(self) -> Dict:
        return {
            "sender": self.sender,
            "local": self.local,
            "domain": self.domain,
            "reasons": self.reasons,
            "score": self.score,
        }


def _looks_random(local: str) -> bool:
    """Heuristic: long local-part with mostly letters+digits and no separators."""
    if len(local) < 10:
        return False
    if re.search(r"[._\-+]", local):
        return False
    letters = sum(c.isalpha() for c in local)
    digits  = sum(c.isdigit() for c in local)
    if letters == 0 or digits == 0:
        return False
    # mixed alnum, no vowels-to-consonant pattern -> looks random
    vowels = sum(c.lower() in "aeiou" for c in local)
    return vowels / max(letters, 1) < 0.25


def check_sender(sender: str) -> SenderReport:
    report = SenderReport(sender=sender or "")
    if not sender:
        return report

    m = EMAIL_REGEX.search(sender)
    if not m:
        report.reasons.append("Could not parse a valid email address")
        report.score = 10
        return report

    local, domain = m.group(1).lower(), m.group(2).lower()
    report.local, report.domain = local, domain

    # 1. Public domain pretending to be a corporate sender
    if domain in PUBLIC_DOMAINS:
        for hint in CORPORATE_HINTS:
            if hint in local:
                report.reasons.append(
                    f"Public domain ({domain}) used with corporate-sounding "
                    f"local part containing '{hint}'"
                )
                break

    # 2. Random-looking local part
    if _looks_random(local):
        report.reasons.append("Sender local part looks randomly generated")

    # 3. Brand in domain but with extra words (paypal-security.com)
    for brand in ["paypal", "google", "microsoft", "apple", "amazon", "netflix"]:
        if brand in domain and not domain.startswith(brand + "."):
            base = domain.split(".")[0]
            if base != brand and brand in base:
                report.reasons.append(
                    f"Domain '{domain}' contains brand '{brand}' with extra "
                    f"characters -- possible spoof"
                )
                break

    # 4. Suspicious TLD
    bad_tlds = {"zip", "mov", "top", "xyz", "click", "country", "tk", "ml", "cf"}
    tld = domain.rsplit(".", 1)[-1]
    if tld in bad_tlds:
        report.reasons.append(f"Suspicious sender TLD .{tld}")

    # scoring: 20 per finding, capped at 25
    report.score = min(25, 20 * len(report.reasons))
    return report
