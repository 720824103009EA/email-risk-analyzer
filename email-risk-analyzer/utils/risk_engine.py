"""
risk_engine.py
--------------
Combines all sub-analyzers into one final report with a 0-100 risk score
and a classification: Safe / Suspicious / High Risk.
"""

from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional

from .analyzer import analyze_text, TextFindings
from .url_checker import check_urls, UrlReport
from .sender_checker import check_sender, SenderReport
from .attachment_checker import check_attachments, AttachmentReport


@dataclass
class RiskReport:
    sender: SenderReport
    text: TextFindings
    urls: UrlReport
    attachments: AttachmentReport
    ml_score: Optional[float] = None      # 0..1 phishing probability, if model used
    total_score: int = 0
    classification: str = "Safe"
    highlights: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "sender": self.sender.to_dict(),
            "text": self.text.to_dict(),
            "urls": self.urls.to_dict(),
            "attachments": self.attachments.to_dict(),
            "ml_score": self.ml_score,
            "total_score": self.total_score,
            "classification": self.classification,
            "highlights": self.highlights,
        }


def classify(score: int) -> str:
    if score <= 30:
        return "Safe"
    if score <= 60:
        return "Suspicious"
    return "High Risk"


def analyze_email(
    sender: str,
    subject: str,
    body: str,
    attachments: Optional[List[str]] = None,
    ml_score: Optional[float] = None,
) -> RiskReport:
    """Run every check and aggregate a final risk report."""
    s = check_sender(sender)
    t = analyze_text(subject or "", body or "")
    u = check_urls(f"{subject}\n{body}")
    a = check_attachments(attachments or [])

    total = s.score + t.score + u.score + a.score
    # Optional ML contribution: blend up to +25 based on phishing probability
    if ml_score is not None:
        total += int(round(ml_score * 25))
    total = max(0, min(100, total))

    highlights: List[str] = []
    if s.reasons:
        highlights.append(f"Sender: {'; '.join(s.reasons)}")
    if t.urgent:
        highlights.append(f"Urgent language: {', '.join(t.urgent)}")
    if t.sensitive:
        highlights.append(f"Sensitive data request: {', '.join(t.sensitive)}")
    if t.threatening:
        highlights.append(f"Threatening language: {', '.join(t.threatening)}")
    if t.lottery:
        highlights.append(f"Lottery / scam bait: {', '.join(t.lottery)}")
    if t.fake_login:
        highlights.append(f"Fake login phrasing: {', '.join(t.fake_login)}")
    risky_urls = [x for x in u.urls if x.reasons]
    if risky_urls:
        highlights.append(
            "Risky URLs: " + "; ".join(f"{x.url} ({', '.join(x.reasons)})"
                                       for x in risky_urls)
        )
    if a.flagged:
        highlights.append(
            "Dangerous attachments: " +
            ", ".join(f"{x['file']}" for x in a.flagged)
        )

    return RiskReport(
        sender=s, text=t, urls=u, attachments=a,
        ml_score=ml_score,
        total_score=total,
        classification=classify(total),
        highlights=highlights,
    )
