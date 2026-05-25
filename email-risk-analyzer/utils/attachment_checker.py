"""
attachment_checker.py
---------------------
Flags dangerous attachment file types.

Why this matters
----------------
Executable and script attachments are one of the most common malware
delivery vectors. Even an archive (.zip, .rar) is risky because it can
contain an executable that bypasses naive scanners.
"""

from __future__ import annotations
import os
from dataclasses import dataclass, field
from typing import List, Dict

DANGEROUS_EXT = {
    ".exe", ".bat", ".cmd", ".com", ".scr", ".pif",
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh",
    ".ps1", ".psm1", ".jar",
    ".zip", ".rar", ".7z", ".iso", ".img",
    ".docm", ".xlsm", ".pptm",   # macro-enabled office docs
    ".lnk", ".hta", ".msi",
}


@dataclass
class AttachmentReport:
    flagged: List[Dict] = field(default_factory=list)
    score: int = 0

    def to_dict(self) -> Dict:
        return {"flagged": self.flagged, "score": self.score}


def check_attachments(filenames: List[str]) -> AttachmentReport:
    report = AttachmentReport()
    if not filenames:
        return report
    for name in filenames:
        name = (name or "").strip()
        if not name:
            continue
        ext = os.path.splitext(name)[1].lower()
        if ext in DANGEROUS_EXT:
            report.flagged.append({"file": name, "extension": ext})
    # +20 per dangerous attachment, capped at 20
    if report.flagged:
        report.score = 20
    return report
