"""
analyzer.py
-----------
Core text-based phishing / risk analyzer.

Why it exists
-------------
Most phishing emails share common linguistic patterns: urgency, threats,
requests for sensitive data, and lottery/prize bait. This module scans
the email *subject* and *body* for those patterns using regex and
keyword lists, returning per-category hits and a partial risk score.

It is intentionally regex/keyword based (no ML required) so it works
offline and is easy to audit -- important for a cybersecurity tool.
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import Dict, List

# ---- Keyword categories (lowercase, matched as whole-ish phrases) -----------

URGENT_PATTERNS = [
    r"\bact now\b", r"\bimmediately\b", r"\burgent\b", r"\bas soon as possible\b",
    r"\bwithin 24 hours\b", r"\baccount.*(suspend|block|lock|disable)",
    r"\bverify.*(now|immediately)\b", r"\blast warning\b", r"\bfinal notice\b",
    r"\bclick here now\b",
]

SENSITIVE_REQUESTS = [
    r"\bpassword\b", r"\bone[- ]?time password\b", r"\botp\b",
    r"\bcvv\b", r"\bpin\b", r"\bcard number\b", r"\bcredit card\b",
    r"\bdebit card\b", r"\bssn\b", r"\bsocial security\b",
    r"\bbank (account|details)\b", r"\baccount number\b",
    r"\bupdate your (account|payment|billing)\b",
]

THREATENING = [
    r"\blegal action\b", r"\bpolice\b", r"\bfine\b", r"\bpenalt(y|ies)\b",
    r"\bterminated\b", r"\bclosed\b", r"\bcriminal\b", r"\bsue\b",
]

LOTTERY_SCAM = [
    r"\bcongratulations?\b", r"\byou(?:'ve| have) won\b", r"\blottery\b",
    r"\bprize\b", r"\bwinner\b", r"\bclaim your\b", r"\bfree gift\b",
    r"\binheritance\b", r"\bmillion(?:s)? of dollars\b", r"\bbitcoin\b",
]

FAKE_LOGIN = [
    r"\bverify your (account|identity|email)\b",
    r"\bre[- ]?activate your account\b",
    r"\bconfirm your (account|password|identity)\b",
    r"\bsign[- ]?in to (continue|verify)\b",
]


@dataclass
class TextFindings:
    """Container for text analysis output."""
    urgent: List[str] = field(default_factory=list)
    sensitive: List[str] = field(default_factory=list)
    threatening: List[str] = field(default_factory=list)
    lottery: List[str] = field(default_factory=list)
    fake_login: List[str] = field(default_factory=list)
    score: int = 0

    def to_dict(self) -> Dict:
        return {
            "urgent": self.urgent,
            "sensitive": self.sensitive,
            "threatening": self.threatening,
            "lottery": self.lottery,
            "fake_login": self.fake_login,
            "score": self.score,
        }


def _find_matches(text: str, patterns: List[str]) -> List[str]:
    """Return the unique matched phrases (lowercased) for a pattern list."""
    found = []
    for pat in patterns:
        for m in re.finditer(pat, text, flags=re.IGNORECASE):
            phrase = m.group(0).lower()
            if phrase not in found:
                found.append(phrase)
    return found


def analyze_text(subject: str, body: str) -> TextFindings:
    """
    Analyze subject + body for risky linguistic patterns.

    Scoring weights (tuned for a 0-100 final composite scale):
        urgent language          : +15
        sensitive data request   : +25
        threatening language     : +15
        lottery / scam bait      : +15
        fake login phrasing      : +20
    """
    combined = f"{subject}\n{body}".lower()

    f = TextFindings()
    f.urgent      = _find_matches(combined, URGENT_PATTERNS)
    f.sensitive   = _find_matches(combined, SENSITIVE_REQUESTS)
    f.threatening = _find_matches(combined, THREATENING)
    f.lottery     = _find_matches(combined, LOTTERY_SCAM)
    f.fake_login  = _find_matches(combined, FAKE_LOGIN)

    score = 0
    if f.urgent:      score += 15
    if f.sensitive:   score += 25
    if f.threatening: score += 15
    if f.lottery:     score += 15
    if f.fake_login:  score += 20
    f.score = score
    return f
