# 🛡️ Email Risk Analyzer

A Python + Streamlit tool that scans an email and classifies it as **Safe**, **Suspicious**, or **High Risk** based on phishing indicators in the sender, text, URLs, and attachments. Includes an optional TF-IDF + Logistic Regression machine-learning model.

Built as a cybersecurity internship project — production-style structure, but beginner-friendly code.

---

## ✨ Features

- **Text analyzer** — urgency, threats, sensitive-data requests, lottery/scam bait, fake-login phrasing
- **URL checker** — shorteners, IP-based URLs, suspicious TLDs (`.zip`, `.top`, `.xyz`…), brand typosquats, non-HTTPS, login-paths on non-brand domains
- **Sender analyzer** — public domains pretending to be companies (e.g. `support-paypal@gmail.com`), random-looking local parts, spoofed brand domains
- **Attachment checker** — flags `.exe`, `.bat`, `.scr`, `.js`, `.vbs`, `.zip`, macro-enabled office docs, and more
- **Risk score 0–100** with three-band classification
- **Streamlit dashboard** — gauge meter, score breakdown bar chart, findings list, downloadable `.txt` / `.json` reports
- **Optional ML model** — TF-IDF + Logistic Regression, blended into the final score

## 📁 Project structure

```
email-risk-analyzer/
├── app.py                       # Streamlit UI
├── requirements.txt
├── README.md
├── model/
│   ├── train_model.py           # Train + save phishing_model.pkl
│   └── phishing_model.pkl       # (generated after training)
├── utils/
│   ├── analyzer.py              # Text / keyword analysis
│   ├── url_checker.py           # URL extraction & risk flags
│   ├── sender_checker.py        # Sender / spoofing checks
│   ├── attachment_checker.py    # Dangerous extensions
│   └── risk_engine.py           # Combines everything → final report
├── dataset/
│   └── phishing_emails.csv      # Tiny sample dataset (text,label)
└── reports/
    └── sample_report.txt
```

## 🚀 Setup

### 1. Clone & create a virtual environment
```bash
git clone <your-repo-url> email-risk-analyzer
cd email-risk-analyzer

python -m venv .venv
# macOS / Linux
source .venv/bin/activate
# Windows
.venv\Scripts\activate
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. (Optional) Train the ML model
The app works without it — but training enables the ML probability column.
```bash
python model/train_model.py
```
This prints accuracy + a confusion matrix and writes `model/phishing_model.pkl`.

### 4. Run the dashboard
```bash
streamlit run app.py
```
Open the URL Streamlit prints (usually <http://localhost:8501>).

## 🧪 Sample test emails

**High Risk**
```
From    : support-paypal@gmail.com
Subject : URGENT: Verify your account immediately
Body    : Your account will be suspended within 24 hours. Confirm your
          password and OTP here: http://paypa1-security.top/login
Attach. : update.exe
```

**Suspicious**
```
From    : noreply@delivery-tracker.xyz
Subject : Your package could not be delivered
Body    : Click here to reschedule: http://bit.ly/track-pkg
```

**Safe**
```
From    : alice@company.com
Subject : Friday's quarterly review
Body    : Reminder, the quarterly review is at 3pm in the main conf room.
          Agenda attached.
```

## 🧠 How it works

1. **Sender** is parsed and checked for public-domain spoofing, random local parts, brand-in-domain tricks, and suspicious TLDs.
2. **Text** (subject + body) is scanned with regex keyword groups for urgency, threats, sensitive-data requests, lottery bait, and fake-login phrasing.
3. **URLs** are extracted and each is evaluated for shorteners, IP-hosts, suspicious TLDs, deep subdomains, brand look-alikes, and login paths on non-brand domains.
4. **Attachments** are matched against a list of dangerous extensions.
5. Each module contributes points; the totals are summed, clamped to **0–100**, and classified:
   - `0–30` → **Safe**
   - `31–60` → **Suspicious**
   - `61–100` → **High Risk**
6. If the ML model is enabled, its phishing probability adds up to **+25** to the total.

## 🔐 Cybersecurity concepts used

- **Phishing taxonomy** — urgency, authority, scarcity, and impersonation cues
- **Typosquatting & homoglyphs** — `paypa1.com`, `g00gle.com`
- **Domain reputation** — abused TLDs, URL shorteners, IP literals
- **Sender spoofing** — display-name vs. domain mismatch, public mailbox impersonation
- **Malware delivery vectors** — executable & macro attachments, archive smuggling
- **Defense in depth** — combining rules + ML so neither single layer is decisive

## 🛣️ Future improvements

- Full email-header parsing (`Received:`, SPF / DKIM / DMARC results)
- WHOIS lookup for sender / link domains
- Blacklist checks (PhishTank, OpenPhish, Spamhaus)
- VirusTotal API integration for URLs and attachment hashes
- PDF report export (via `fpdf2` or `reportlab`)
- Persistent scan history (SQLite) and per-user dashboards
- Dockerfile + CI

## 🖼️ Screenshots

> _Add screenshots of the dashboard here after running it locally._

---

## 📝 Resume description

> **Email Risk Analyzer** — Built a Python + Streamlit tool that classifies emails as Safe / Suspicious / High Risk using rule-based detection (regex, keyword lists, URL & sender heuristics, dangerous-attachment checks) combined with a TF-IDF + Logistic Regression phishing classifier. Produces a 0–100 risk score with a Plotly gauge, per-module breakdown chart, highlighted findings, and downloadable reports.

## ❓ Interview Q&A

**Q: How does your tool decide an email is phishing?**
A combined score from four rule-based modules (sender, text, URLs, attachments) plus an optional ML probability. Each module is auditable on its own, which matters in security tooling.

**Q: Why both rules and ML?**
Rules catch known patterns with full transparency; ML generalises to phrasing the rules don't cover. Blending them means one bad model update can't silently miss obvious phishing.

**Q: How do you detect typosquatted domains?**
`tldextract` gives the registered domain, then we check for brand substrings (`paypal`, `google`…), common character substitutions (`o→0`, `l→1`), and abused TLDs.

**Q: Why is `support-paypal@gmail.com` suspicious?**
The sender's *registered* domain is `gmail.com` — a public mailbox — but the local part claims a corporate identity. Real PayPal mail comes from `@paypal.com`.

**Q: Why flag `.zip` and `.mov` TLDs?**
Google opened them as TLDs in 2023; attackers use them to make URLs look like attachment filenames (`invoice.zip`) and trick users into clicking.

**Q: How would you scale this?**
Move the analyzer behind a FastAPI service, queue scans with Celery/Redis, cache WHOIS/VirusTotal results, and persist scans + verdicts in Postgres for analyst review.
