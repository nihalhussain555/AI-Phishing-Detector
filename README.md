# 🛡️ AI Phishing Detector & Web Trust Analyzer

> **An AI-powered web security and information verification platform that analyzes website URLs, domains, and online claims to identify phishing threats, suspicious domains, and potentially misleading information.**

---

## 📌 Overview

**AI Phishing Detector & Web Trust Analyzer** is an AI-powered cybersecurity and information verification system designed to help users determine whether a website, URL, domain, or online claim should be trusted.

The platform combines:

* 🤖 Machine Learning
* 🔗 URL analysis
* 🌐 Website analysis
* 🔍 Domain intelligence
* 🛡️ Phishing detection
* 📰 Fact verification
* 📊 Risk scoring
* 🧠 Explainable AI

Instead of providing only a simple **"Safe" or "Phishing"** result, the system provides a detailed explanation of the detected risks.

---

## 🚀 Live Demo

🌐 **Try the AI Phishing Detector:**
**[Live Demo](https://ai-phishing-detector-tnlt.onrender.com/)**

### 🔗 Quick Test

Enter a website URL into the analyzer:

```text
https://example.com
```

The system analyzes the URL and provides:

```text
┌──────────────────────────────────────┐
│        AI WEB TRUST ANALYZER         │
├──────────────────────────────────────┤
│                                      │
│ URL: https://example.com             │
│                                      │
│ Risk Score: 12 / 100                 │
│ Status: 🟢 LOW RISK                  │
│                                      │
│ ✓ HTTPS Enabled                      │
│ ✓ Normal URL Structure               │
│ ✓ No Suspicious Indicators           │
│                                      │
└──────────────────────────────────────┘
```

---

# 🎯 Core Modules

The project is divided into three major intelligence systems:

```text
                    AI WEB TRUST ANALYZER
                            │
             ┌──────────────┼──────────────┐
             │              │              │
             ▼              ▼              ▼
       WEBSITE/URL       DOMAIN        FACT CHECK
        ANALYSIS         ANALYSIS       VERIFICATION
             │              │              │
             └──────────────┼──────────────┘
                            ▼
                    AI RISK ASSESSMENT
                            │
                            ▼
                    TRUST / WARNING
```

---

# 🔗 1. Website URL Analysis

Users can enter any website URL for analysis.

The system analyzes:

* URL length
* HTTPS availability
* Domain structure
* Subdomains
* Special characters
* Suspicious keywords
* IP-based URLs
* URL depth
* Redirects
* Domain similarity
* Login-related paths

---

# 🌐 2. Website Content Analysis

The system can inspect:

* HTML forms
* Password inputs
* Login fields
* Hidden fields
* External links
* Form actions
* JavaScript
* Iframes
* Redirect behavior
* Credential collection patterns

---

# 🔍 3. Domain Analysis

The domain analyzer evaluates:

* Domain structure
* HTTPS
* SSL information
* Domain age
* Subdomains
* Redirects
* IP-based URLs
* Suspicious TLDs
* Typosquatting
* Brand impersonation

---

# 🏷️ 4. Brand Impersonation Detection

Example:

```text
URL:

paypa1-secure-login.example

Possible Brand:

PayPal

Similarity:

96%

⚠️ BRAND IMPERSONATION DETECTED
```

---

# 📰 5. AI Fact Verification

The system can analyze claims from:

* News articles
* Social media
* Blogs
* Messages
* Websites
* User-provided text

The system searches available fact-checking evidence and provides an understandable assessment.

Possible results:

```text
✅ TRUE

🟢 MOSTLY TRUE

🟡 PARTIALLY TRUE

🟠 MISLEADING

🔴 MOSTLY FALSE

🚨 FALSE

⚪ UNVERIFIED
```

---

# 📚 6. Evidence-Based Verification

```text
User Claim
    ↓
Claim Extraction
    ↓
Fact-Check Search
    ↓
Trusted Source Search
    ↓
Evidence Collection
    ↓
Evidence Comparison
    ↓
AI Reasoning
    ↓
Final Assessment
```

---

# 📊 7. Unified Trust Score

The system combines multiple signals into an understandable score.

```text
                    TRUST SCORE
                        78/100
                           │
             ┌─────────────┼─────────────┐
             │             │             │
          URL Risk     Domain Risk    Content
             │             │             │
             85            72            76
```

---

# 🤖 8. Explainable AI

The system explains why a website or claim received a particular result.

Example:

```text
AI EXPLANATION

Risk Score: 91/100

Main Reasons:

1. Suspicious domain structure
2. Brand name similarity detected
3. Login credentials requested
4. Website contains suspicious redirects
5. Domain characteristics indicate elevated risk
```

---

# 📈 9. Security Dashboard

The dashboard displays:

* Total scans
* Phishing detections
* Suspicious domains
* Fact checks
* Unverified claims
* Recent activity
* Risk distribution
* Scan history

---

# 📝 10. Detailed Analysis Reports

### Website Report

```text
Target URL
Classification
Risk Score
Domain Information
Security Indicators
Detected Threats
AI Explanation
Recommended Actions
```

### Fact Verification Report

```text
Claim
Claimant
Verdict
Confidence
Evidence
Fact-check sources
Publication dates
AI explanation
```

---

# 🗄️ 11. Scan History

MongoDB stores analysis history including:

* URLs
* Domains
* Claims
* Results
* Risk scores
* Dates
* Reports

---

# 🧪 12. Model, Training and Measured Performance

The classifier is an XGBoost model over 45 lexical and structural URL
features (`utils/feature_extractor.py`). It reads the address only, never
the network, so a verdict exists even when the target is unreachable and no
request budget is spent getting it.

Measured on the hold-out split recorded in `model/model_metrics.json`:

| | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Current model | 90.70% | 91.63% | 89.62% | 90.62% |
| Previous baseline | 89.80% | 89.98% | 89.62% | 89.80% |

* 4,083 training rows, 1,000 held out, 84 hand-written legitimate URLs added
  specifically to suppress false positives on ordinary words.
* Targeted checks: 100% of crafted lookalike domains caught, and 12.5% of
  the deliberate near-brand legitimate set still misclassified - reported
  rather than hidden, because that residual is where this design's errors
  live.

Retrain with:

```bash
pip install -r requirements-dev.txt
python model/train_model.py
```

`requirements-dev.txt` exists so the training-only packages stay out of the
runtime install; Render's build reads `requirements.txt` alone.

**Degradation, not a crash.** The artifact loads lazily. If it is missing,
unreadable, or built for a different interpreter, the app logs why, disables
the classifier, keeps serving scans from the rule layer, and reports the
verdict as rule-derived - and `/health` returns 503 so the gap is visible
instead of silent. `model/train_model.py` must be re-run after any change to
`FEATURE_NAMES`, because the loader refuses an artifact whose input count
disagrees with the extractor.

---

# 🛠️ Technology Stack

## Frontend

* Server-rendered Jinja2 templates
* CSS3, responsive, light/dark theme
* No client-side JavaScript: the Content-Security-Policy sets
  `script-src 'none'`, so every page works with scripting disabled and
  there is no browser-side code to inject into

## Backend

* Python
* Flask (app factory + blueprints)
* REST API under `/api/`
* Requests, BeautifulSoup, lxml, trafilatura
* gunicorn (gthread) for deployment

## Machine Learning

* Scikit-learn + XGBoost (`XGBClassifier`, 45 lexical URL features)
* NumPy, Joblib (runtime)
* Pandas (retraining only - see `requirements-dev.txt`)
* SHAP-style additive attributions via `pred_contribs`, so the report quotes
  the classifier's own feature weights

## Database

* MongoDB
* MongoDB Atlas
* PyMongo

## AI / NLP

* TF-IDF semantic similarity for evidence ranking
* Claim extraction
* Multi-stage source retrieval (GNews → DuckDuckGo → Wikipedia)
* Brand-similarity analysis (Levenshtein + homoglyph normalisation)
* Explainable AI: every statement in a report is derived from a measurement
  the scan actually made

## Security engineering

* SSRF guard with per-hop IP pinning, private-range rejection and byte caps
* Wall-clock budgets threaded through every network stage
* TLS assessment distinguishes a chain the store rejects from a check that
  never completed, and verifies against the same CA bundle that fetched the
  page - so a site is never accused on the strength of the scanner's own
  trust store
* CSRF token on the only state-changing form
* Upload validation, image decompression-bomb defence
* Security headers, SameSite cookies, per-visitor rate limiting

---

# 🏗️ Architecture

```text
                         USER
                           │
                           ▼
                  ┌─────────────────┐
                  │  WEB FRONTEND   │
                  └────────┬────────┘
                           │
                           ▼
                  ┌─────────────────┐
                  │    FLASK API    │
                  └────────┬────────┘
                           │
          ┌────────────────┼─────────────────┐
          │                │                 │
          ▼                ▼                 ▼
    ┌───────────┐    ┌───────────┐    ┌────────────┐
    │ URL       │    │ DOMAIN    │    │ FACT       │
    │ ANALYZER  │    │ ANALYZER  │    │ VERIFIER   │
    └─────┬─────┘    └─────┬─────┘    └─────┬──────┘
          │                │                 │
          ▼                ▼                 ▼
    ┌───────────┐    ┌───────────┐    ┌────────────┐
    │ ML MODEL  │    │ THREAT    │    │ EVIDENCE   │
    │           │    │ INTEL     │    │ SEARCH     │
    └─────┬─────┘    └─────┬─────┘    └─────┬──────┘
          │                │                 │
          └────────────────┼─────────────────┘
                           ▼
                  ┌─────────────────┐
                  │ AI RISK ENGINE  │
                  └────────┬────────┘
                           │
                           ▼
                  ┌─────────────────┐
                  │ RESULT + REPORT │
                  └────────┬────────┘
                           │
                           ▼
                     ┌───────────┐
                     │  MongoDB  │
                     └───────────┘
```

---

# 📂 Project Structure

```text
AI-Phishing-Detector/
│
├── app.py                  # App factory, security headers, /health
├── config.py               # Every value read from the environment
├── rate_limits.py          # Shared limiter, keyed on the visitor's address
├── Procfile                # Start command for a dashboard-created service
├── render.yaml             # Blueprint for a new service
├── .python-version         # Interpreter Render installs
│
├── routes/                 # scan, email, qr, history, dashboard, api, verify
├── services/               # risk engine, connectivity, trust, explain,
│                           #   qr, email, export, analytics, scan, ML loader
├── utils/                  # feature extractor, SSRF guard, validators,
│                           #   CSRF, helpers
├── database/mongodb.py     # Atlas client, reconnect + background backfill
├── model/                  # phishing_model.pkl, dataset.csv, train_model.py
├── templates/              # Server-rendered pages, no client JS required
├── static/                 # CSS and images only - the CSP forbids scripts
└── screenshots/
```

There is no separate `frontend/` or `backend/` directory: the pages are
Jinja2 templates served by the same Flask process, and the REST API under
`/api/` returns the same reports the HTML pages render.

---

# ⚙️ Installation

Requires the interpreter recorded in `.python-version`. A version that
differs from the one the artifact was trained on can refuse to unpickle
`model/phishing_model.pkl`, in which case the app still boots and serves
scans from the rule layer, with the classifier disabled and logged.

```bash
git clone https://github.com/YOUR_USERNAME/AI-Phishing-Detector.git
cd AI-Phishing-Detector

python -m venv .venv
```

### Windows - PowerShell

```powershell
.venv\Scripts\Activate.ps1
python app.py
```

If that raises `running scripts is disabled on this system`, PowerShell's
execution policy is blocking the activation script. Unblock it for the current
window only, or skip activation entirely (next block):

```powershell
Set-ExecutionPolicy -Scope Process ExecutionPolicy Bypass
```

### Windows - cmd.exe

```bat
.venv\Scripts\activate.bat
python app.py
```

### Any shell, no activation step

Calling the venv's interpreter directly is equivalent and cannot pick up the
wrong Python by accident:

```powershell
.venv\Scripts\python.exe app.py
```

```bash
.venv/bin/python app.py
```

### Linux / macOS

```bash
source .venv/bin/activate
python app.py
```

### If it fails with `ModuleNotFoundError: No module named 'flask_limiter'`
### (or `cv2`, `fpdf`, `xgboost`, `dotenv`)

The app is running but the interpreter is not the virtualenv - bare `python`
resolved to a global install that has a different, partly overlapping set of
packages. Nothing in the code is wrong, so do not reinstall into that
interpreter; check which Python is answering:

```powershell
python -c "import sys; print(sys.executable)"
```

A correct run prints a path inside `.venv\Scripts\`, not a path under
`AppData\Local\Programs\Python\...` or `/usr/lib/python3`. Then activate (or
use `.venv\Scripts\python.exe` explicitly) and verify against the pins before
starting the app:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Version drift matters here rather than being cosmetic: `requirements.txt` pins
the exact numpy / scikit-learn / xgboost set `model/phishing_model.pkl` was
validated against, and a global install carrying newer builds can load the
app while changing what the classifier actually predicts.

Install dependencies into the fresh venv:

```bash
pip install -r requirements.txt
```

Retraining additionally needs the training-only packages, which are kept out
of the runtime file so Render does not install them:

```bash
pip install -r requirements-dev.txt
python model/train_model.py
```

---

# 🔐 Environment Variables

Copy the template and fill it in:

```bash
cp .env.example .env      # Windows: copy .env.example .env
```

`.env.example` documents every variable and its default. The short version:

| Variable | Required | Purpose |
|---|---|---|
| `MONGO_URI` | For history | MongoDB Atlas connection string. Unset or unreachable degrades the app to live-only scanning; it never blocks a scan. |
| `SECRET_KEY` | Strongly | Signs the session cookie and the history CSRF token. Unset, `app.py` generates a fresh one per boot and per worker, so sessions break on every restart. |
| `GROQ_API_KEY` | Optional | Plain-language narrative on scan reports and the fact-check verdict. |
| `GNEWS_API_KEY` | Optional | Live news search for fact verification. |
| `FLASK_DEBUG` | Optional | `true` locally only. |

Everything else has a working default: `MAX_UPLOAD_BYTES`,
`QR_MAX_UPLOAD_BYTES`, `RATE_LIMIT_DEFAULT`, `RATE_LIMIT_SCAN`,
`CORS_ORIGIN`, `SESSION_LIFETIME_SECONDS`, `RECONCILE_HISTORY`,
`APP_VERSION`, `GROQ_MODEL`, and `PORT` (injected by the platform).

**Never commit `.env` to GitHub.** It is gitignored, but gitignore only
prevents *future* commits - anything already pushed stays in history. If a
live key has ever been committed, rotate it at the provider (Atlas, Groq,
GNews); deleting the file from the tip does not un-publish it.

---

# ▶️ Run the Application

```bash
python app.py
```

Open http://127.0.0.1:5000 - the port comes from `PORT` when it is set.

---

# 🚀 Deploying on Render

Two paths, and the settings are identical either way.

### A. New service from the Blueprint (recommended)

1. Push this repository to GitHub.
2. Render → **New** → **Blueprint** → pick the repo. Render reads
   `render.yaml` in full, including the health check path.
3. When the plan screen asks for the values marked `sync: false`, paste in
   `MONGO_URI`, and `GROQ_API_KEY` / `GNEWS_API_KEY` if you use them.
   `SECRET_KEY` is generated for you.
4. Deploy, then confirm `https://<service>.onrender.com/health` returns
   `{"status": "ok", "ml_model": "loaded", "database": "connected"}`.

### B. Existing dashboard-created service

A service created through **New Web Service** ignores `render.yaml` - the
blueprint only drives services it created. Set these in that service's
settings instead.

| Setting | Value |
|---|---|
| Runtime | Python 3 |
| Build Command | `pip install -r requirements.txt` |
| Start Command | the `web:` line in `Procfile`, verbatim |
| Instance Type | Free |
| Health Check Path | `/health` |
| Environment Variables | see below |

Start command:

```text
gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 3 --worker-class gthread --timeout 120 --graceful-timeout 30 --keep-alive 5 --access-logfile - --error-logfile -
```

Environment variables to add in the dashboard:

| Key | Value |
|---|---|
| `PYTHON_VERSION` | `3.13.13` |
| `SECRET_KEY` | Random, 32+ characters, generated once and never committed |
| `MONGO_URI` | Your Atlas string |
| `GROQ_API_KEY` | Optional |
| `GNEWS_API_KEY` | Optional |
| `FLASK_DEBUG` | `false` |

`PYTHON_VERSION` is the one that decides whether the build succeeds at all.
The repository also carries a `.python-version` file, which Render's Python
build reads the same way; set the env var too, because a dashboard-created
service can be rebuilt from a commit that predates that file.

### Why each of these values

- **`PYTHON_VERSION` matters more than it looks.** Render does not read
  `runtime.txt`, and its default Python for services created recently is
  3.14, which has no wheels here for the pinned ML stack. The build would
  fail compiling, or install a mismatched version that refuses the pickle.
- **One worker.** The classifier plus numpy/scikit-learn/xgboost resident set
  is a few hundred megabytes against the free instance's 512 MB. A second
  worker is a second copy of the model and an out-of-memory kill loop.
  Threads are what covers concurrency, because a scan is mostly waiting on
  the target site's HTTP response.
- **`--timeout 120`** stays above the application's own ceilings
  (`SCAN_BUDGET_SECONDS = 45`, `BULK_BUDGET_SECONDS = 100` in
  `services/scan_service.py`), so a slow scan is cut short by the code that
  can report which stage timed out rather than by the server.
- **`/health`** loads the model lazily, so the first probe is what proves the
  artifact is readable. It answers non-200 when the classifier failed to
  load, which turns a silently degraded deployment into a visible one. It
  also reports a real MongoDB round trip when `MONGO_URI` is set.
- **`SECRET_KEY`** must be set explicitly, or the CSRF token on the history
  delete form stops validating after every restart and every flash message
  is lost.
- **Cold starts.** Free instances spin down after ~15 minutes idle; the first
  request after that pays container start plus a lazy model load. That cost
  lands on `/health` on the first probe rather than on a visitor's scan, but
  it is still a cold start - not a hang.

### If the deploy misbehaves

| Symptom | Cause | Fix |
|---|---|---|
| Build fails installing `xgboost`/`numpy`/`lxml` | Wrong Python | Set `PYTHON_VERSION=3.13.13`, redeploy. |
| `/health` returns 503 with `"ml_model": "unavailable"`, verdicts rule-only | Missing or mismatched artifact | Check the build log for the `[PhishingML]` line; confirm `model/phishing_model.pkl` is committed and `PYTHON_VERSION` matches the training interpreter, or retrain. |
| `429` for everyone at once | `ProxyFix` bypassed or limiter storage changed | Leave `rate_limits.py` keying on `request.remote_addr`; Render's `X-Forwarded-For` is a single trusted hop. |
| History empty but scans work | Atlas network / IP access list | Atlas → Network Access: allow `0.0.0.0/0` (free-tier Render IPs are not static). |
| `502` right after deploy | Container still booting | Read the render log; `/health` should settle within the first minute. |

---

# 🚀 Future Enhancements

Shipped:

* [x] Email phishing detection (`/email`: headers, SPF/DKIM/DMARC, link and
  attachment analysis)
* [x] QR-code image analysis (`/qr`: payload extraction plus the same URL
  pipeline, without a browser)
* [x] SSL certificate analysis (validation state, issuer, expiry)
* [x] AI-generated threat reports (narrative generated from measured
  findings only)
* [x] PDF report generation
* [x] CSV and PDF history exports
* [x] Bulk URL scanning (API only: `POST /api/scan/bulk`)

Still to do:

* [ ] Chrome / Edge browser extension
* [ ] Real-time website protection
* [ ] Screenshot phishing detection (page-content matching, not QR payloads)
* [ ] SMS scam detection
* [ ] Multilingual fact verification
* [ ] Image-based misinformation detection
* [ ] Advanced domain reputation scoring
* [ ] WHOIS/RDAP integration
* [ ] DNS analysis
* [ ] Threat intelligence feeds
* [ ] Real-time notifications
* [ ] Deep Learning models
* [ ] Transformer-based claim verification

---

# 🎯 Project Objectives

* Detect phishing websites.
* Analyze suspicious URLs.
* Analyze domain-level risks.
* Identify possible brand impersonation.
* Inspect website security indicators.
* Verify online claims against available evidence.
* Provide explainable AI results.
* Generate understandable risk scores.
* Maintain scan history.
* Help users make safer decisions online.

---

# 🛡️ Security Disclaimer

This project is intended for **educational, research, and defensive cybersecurity purposes**.

Automated AI predictions are not guaranteed to be correct. Fact verification results should be interpreted together with the cited evidence and source information rather than treated as absolute truth.

---

# 👨‍💻 Author

**Nihal Hussain**

Computer Science & Engineering Student

### Interests

* Artificial Intelligence
* Machine Learning
* Cybersecurity
* Full-Stack Development
* Generative AI
* Information Verification

---

# ⭐ Support

If you find this project useful, consider giving the repository a ⭐.

---

# 📜 License

This project is licensed under the **MIT License**.
