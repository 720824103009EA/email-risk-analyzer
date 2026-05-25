"""
app.py
------
Streamlit dashboard for the Email Risk Analyzer.

Run:
    streamlit run app.py
"""

from __future__ import annotations
import io
import os
import json
from datetime import datetime
from typing import List, Optional

import streamlit as st
import pandas as pd
import plotly.graph_objects as go

from utils.risk_engine import analyze_email, RiskReport

# Optional ML model
MODEL_PATH = os.path.join(os.path.dirname(__file__), "model", "phishing_model.pkl")
_ml_model = None
try:
    import joblib
    if os.path.exists(MODEL_PATH):
        _ml_model = joblib.load(MODEL_PATH)
except Exception:
    _ml_model = None


# ---------- Page setup -------------------------------------------------------

st.set_page_config(
    page_title="Email Risk Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Simple dark-mode-friendly styling
st.markdown(
    """
    <style>
    .risk-badge {
        display:inline-block; padding:6px 14px; border-radius:999px;
        font-weight:600; font-size:0.95rem;
    }
    .risk-safe   { background:#10b98122; color:#10b981; }
    .risk-susp   { background:#f59e0b22; color:#f59e0b; }
    .risk-high   { background:#ef444422; color:#ef4444; }
    .finding     { padding:8px 12px; border-left:3px solid #ef4444;
                   background:#1f1f1f0a; margin:6px 0; border-radius:4px; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("🛡️ Email Risk Analyzer")
st.caption(
    "Scan an email for phishing patterns, risky URLs, spoofed senders and "
    "dangerous attachments."
)

# ---------- Sidebar ----------------------------------------------------------

with st.sidebar:
    st.header("About")
    st.write(
        "This tool combines rule-based detection (regex + keyword lists) with "
        "an optional TF-IDF + Logistic-Regression classifier to score emails "
        "on a 0–100 risk scale."
    )
    st.markdown("**Classification thresholds**")
    st.markdown("- 0–30 → ✅ Safe\n- 31–60 → ⚠️ Suspicious\n- 61–100 → 🚨 High Risk")
    st.markdown("---")
    st.markdown("**ML model status**")
    st.write("Loaded ✅" if _ml_model else "Not trained — run `python model/train_model.py`")

# ---------- Input form -------------------------------------------------------

with st.form("email_form"):
    c1, c2 = st.columns(2)
    with c1:
        sender = st.text_input("From (sender email)", placeholder="support-paypal@gmail.com")
    with c2:
        attachments_raw = st.text_input(
            "Attachments (comma-separated filenames)",
            placeholder="invoice.pdf, update.exe",
        )
    subject = st.text_input("Subject", placeholder="URGENT: Verify your account immediately")
    body = st.text_area(
        "Email body",
        height=220,
        placeholder="Paste the full email body here…",
    )
    use_ml = st.checkbox("Use ML model (if available)", value=bool(_ml_model))
    submitted = st.form_submit_button("🔍 Analyze")

# ---------- Analysis ---------------------------------------------------------

def _ml_phish_prob(text: str) -> Optional[float]:
    if not _ml_model or not text.strip():
        return None
    try:
        proba = _ml_model.predict_proba([text])[0]
        # find probability for class "1"
        if hasattr(_ml_model.named_steps["clf"], "classes_"):
            classes = list(_ml_model.named_steps["clf"].classes_)
            if 1 in classes:
                return float(proba[classes.index(1)])
        return float(proba[-1])
    except Exception:
        return None


def _render_report(r: RiskReport) -> None:
    score = r.total_score
    if r.classification == "Safe":
        badge_class = "risk-safe"
        emoji = "✅"
    elif r.classification == "Suspicious":
        badge_class = "risk-susp"
        emoji = "⚠️"
    else:
        badge_class = "risk-high"
        emoji = "🚨"

    top1, top2 = st.columns([1, 2])
    with top1:
        st.markdown(
            f"<span class='risk-badge {badge_class}'>{emoji} "
            f"{r.classification} — {score}/100</span>",
            unsafe_allow_html=True,
        )
        if r.ml_score is not None:
            st.metric("ML phishing probability", f"{r.ml_score*100:.1f}%")

    with top2:
        # Risk meter (gauge)
        gauge = go.Figure(go.Indicator(
            mode="gauge+number",
            value=score,
            title={"text": "Risk score"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#ef4444" if score > 60
                                 else "#f59e0b" if score > 30 else "#10b981"},
                "steps": [
                    {"range": [0, 30],  "color": "#10b98133"},
                    {"range": [30, 60], "color": "#f59e0b33"},
                    {"range": [60, 100],"color": "#ef444433"},
                ],
            },
        ))
        gauge.update_layout(height=220, margin=dict(l=10, r=10, t=30, b=10))
        st.plotly_chart(gauge, use_container_width=True)

    # Per-category bar chart
    cats = {
        "Sender":      r.sender.score,
        "Text":        r.text.score,
        "URLs":        r.urls.score,
        "Attachments": r.attachments.score,
        "ML":          int(round((r.ml_score or 0) * 25)),
    }
    bar_df = pd.DataFrame({"Category": list(cats.keys()),
                           "Score": list(cats.values())})
    st.subheader("Score breakdown")
    st.bar_chart(bar_df, x="Category", y="Score", height=240)

    # Findings
    st.subheader("Findings")
    if r.highlights:
        for h in r.highlights:
            st.markdown(f"<div class='finding'>🔸 {h}</div>", unsafe_allow_html=True)
    else:
        st.success("No suspicious patterns detected.")

    # Raw JSON expander
    with st.expander("Raw report (JSON)"):
        st.json(r.to_dict())

    # Download report
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    txt_report = _build_text_report(r, sender, subject)
    st.download_button(
        "⬇️ Download report (.txt)",
        data=txt_report,
        file_name=f"email_risk_report_{ts}.txt",
        mime="text/plain",
    )
    st.download_button(
        "⬇️ Download report (.json)",
        data=json.dumps(r.to_dict(), indent=2),
        file_name=f"email_risk_report_{ts}.json",
        mime="application/json",
    )


def _build_text_report(r: RiskReport, sender: str, subject: str) -> str:
    lines = [
        "Email Risk Analyzer — Report",
        "=" * 40,
        f"Generated     : {datetime.now().isoformat(timespec='seconds')}",
        f"Sender        : {sender}",
        f"Subject       : {subject}",
        f"Classification: {r.classification} (score {r.total_score}/100)",
        "",
        "Highlights:",
    ]
    if r.highlights:
        lines += [f"- {h}" for h in r.highlights]
    else:
        lines.append("- None")
    if r.ml_score is not None:
        lines.append(f"\nML phishing probability: {r.ml_score*100:.1f}%")
    return "\n".join(lines)


if submitted:
    if not (subject or body or sender):
        st.warning("Please enter at least a sender, subject, or body.")
    else:
        attachments: List[str] = [a.strip() for a in attachments_raw.split(",") if a.strip()]
        ml_score = _ml_phish_prob(f"{subject}\n{body}") if use_ml else None
        report = analyze_email(
            sender=sender, subject=subject, body=body,
            attachments=attachments, ml_score=ml_score,
        )
        _render_report(report)
else:
    st.info("Fill in the form above and click **Analyze** to scan an email.")
