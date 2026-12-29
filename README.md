# Deception Scan — AI-Powered Phishing & Fake Website Detection Platform

Deception Scan is a full-stack cybersecurity platform that analyzes submitted URLs using a trained machine learning model, 32 lexical/structural features, explainable AI (SHAP TreeExplainer), SSRF-protected passive DNS/TLS checks, and modular threat intelligence integrations.

> **Important:** Deception Scan provides **risk assessments**, never absolute security guarantees. Automated detection can produce false positives and false negatives.

---

## 1. Key Features

- **Real ML Classification:** Compares Logistic Regression, Random Forest, HistGradientBoosting, and XGBoost on the public **PhiUSIIL Phishing URL Dataset** (UCI ID 967, CC BY 4.0) with zero domain or URL leakage between train and test sets.
- **Explainable Predictions:** Uses SHAP TreeExplainer (with standardized deviation fallback) to show which URL characteristics pushed a score toward phishing or legitimate.
- **Shared Feature Pipeline:** `backend/ml/features/url_features.py` is imported by both offline training and live FastAPI inference to prevent training/serving skew.
- **SSRF-Safe Passive Analysis:** Never opens or executes submitted URLs. Blocks localhost, loopback, private, link-local, multicast, and reserved IP ranges before any DNS/TLS check.
- **Modular Threat Intelligence:** Optional Google Safe Browsing API v4 and PhishTank integrations with honest `match` / `clean` / `unavailable` / `error` reporting and in-memory TTL caching.
- **Full Persistence & Analytics:** SQLAlchemy ORM + Alembic migrations (SQLite for development, PostgreSQL-ready via `DATABASE_URL`). Dashboard live scan counts are strictly separated from held-out ML test metrics.
- **Modern Dark SaaS UI:** Next.js (App Router + TypeScript + Tailwind CSS + Recharts + Framer Motion) with 8 routes: Home, Dashboard, URL Scanner, Scan History, Threat Intel, Model Metrics, About/Docs, and Settings.

---

## 2. Architecture

```mermaid
flowchart LR
    U[User / Browser] -->|Submit URL| FE["Next.js Frontend\n(App Router + TypeScript)"]
    FE -->|REST JSON| API["FastAPI Backend\n(Validation + Rate Limit + SSRF Guard)"]
    API --> FEAT["URL Feature Extractor\n(Shared with ML Training)"]
    FEAT --> ML["ML Classifier + Explainability\n(XGBoost + SHAP)"]
    API --> NET["Passive Domain Analyzer\n(DNS / TLS, SSRF-Protected)"]
    API --> TI["Threat Intelligence Service\n(Optional Providers + Cache)"]
    ML --> SCORE["Risk Aggregator\n(SAFE / SUSPICIOUS / PHISHING + 0-100 Score)"]
    NET --> SCORE
    TI --> SCORE
    SCORE --> DB[("SQLite / PostgreSQL\n(SQLAlchemy + Alembic)")]
    API -->|Structured Report JSON| FE
```

---

## 3. Technology Stack

- **Frontend:** Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS, Framer Motion, Lucide React, Recharts
- **Backend:** Python 3.14, FastAPI, Pydantic v2, Uvicorn, HTTPX, DNSPython, TLDExtract
- **ML & XAI:** Pandas, NumPy, Scikit-learn, XGBoost, SHAP, Joblib, Matplotlib
- **Database:** SQLite (dev) / PostgreSQL (prod-ready), SQLAlchemy ORM, Alembic migrations
- **Testing:** Pytest (23 ML, API, DB, Threat Intel & Security tests)

---

## 4. Dataset & Model Evaluation

- **Dataset:** [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (UCI ID `967`, CC BY 4.0)
- **Records:** `235,795` raw rows → `235,787` valid URLs → **`235,348`** deduplicated URLs (`100,498` phishing / `134,850` legitimate)
- **Label Normalization:** Original PhiUSIIL encodes `1 = legitimate, 0 = phishing`. Preprocessing inverts this to standard binary convention: **`1 = phishing, 0 = legitimate`**.
- **Leakage Prevention:** `StratifiedGroupKFold` (5 folds, fold 0 held out) grouped by registered domain (eTLD+1):
  - Train set: `188,278` rows (`140,404` unique domains)
  - Test set: `47,070` rows (`35,103` unique domains)
  - **Domain overlap:** `0` · **URL overlap:** `0`

### Held-Out Test Set Results

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC | Selection Score |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Logistic Regression | 99.54% | 99.89% | 99.03% | 99.46% | 99.77% | 99.82% | 0.9943 |
| Random Forest | 99.76% | 99.96% | 99.48% | 99.72% | 99.85% | 99.89% | 0.9970 |
| HistGradientBoosting | 99.75% | 99.92% | 99.50% | 99.71% | 99.87% | 99.89% | 0.9970 |
| **XGBoost** *(selected)* | **99.76%** | **99.92%** | **99.52%** | **99.72%** | **99.84%** | **99.88%** | **0.9970** |

*Selection criterion:* `0.45 * F1 + 0.30 * Recall + 0.15 * PR-AUC + 0.10 * Precision` (prioritizes phishing detection quality over raw accuracy).

> **Honest Caveat:** High benchmark scores (~99.7%) on PhiUSIIL reflect dataset characteristics (e.g., many legitimate entries begin with `https://www.`). Real-world phishing increasingly uses HTTPS, URL shorteners, and compromised legitimate domains, so live performance will be lower than benchmark metrics.

---

## 5. Quick Start (Local Development)

### 5.1 Environment Setup
```bash
cp .env.example .env
```
All optional threat intelligence keys (`GOOGLE_SAFE_BROWSING_API_KEY`, `PHISHTANK_API_KEY`) can remain blank — the platform degrades honestly to `unavailable`.

### 5.2 Backend (FastAPI)
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```
API docs will be available at `http://localhost:8000/docs`.

*(Optional)* Re-run preprocessing and training yourself:
```bash
cd backend
# Place PhiUSIIL_Phishing_URL_Dataset.csv in backend/ml/datasets/ (see backend/ml/datasets/README.md)
PYTHONPATH=. .venv/bin/python -m ml.preprocessing.preprocess
PYTHONPATH=. .venv/bin/python -m ml.training.train
```

### 5.3 Frontend (Next.js)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000`.

---

## 6. REST API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Backend, database, model, and threat intel provider status |
| `POST` | `/api/scan` | Run full URL assessment, explainability, passive checks, and persist |
| `GET` | `/api/scans` | Paginated scan history (`page`, `page_size`, `classification`, `search`) |
| `GET` | `/api/scans/{id}` | Retrieve full report for a single scan |
| `DELETE` | `/api/scans/{id}` | Delete a single scan record |
| `DELETE` | `/api/scans` | Clear all scan history |
| `GET` | `/api/dashboard/stats` | Real database scan statistics, daily activity & top indicators |
| `GET` | `/api/model/info` | Active model metadata, version, and summary metrics |
| `GET` | `/api/model/performance` | Full evaluation report across all compared models |
| `GET` | `/api/model/plots/{name}` | Serve evaluation PNG plots |

---

## 7. Testing

```bash
# Backend, ML, DB, Threat Intel & SSRF Security tests
PYTHONPATH=backend backend/.venv/bin/pytest backend/tests/test_deceptionscan.py -v

# Frontend TypeScript check & production build
cd frontend && npm run typecheck && npm run build
```

---

## 8. Security & Limitations

- **No active browsing:** Submitted URLs are never rendered or executed.
- **SSRF protection:** Private, loopback, link-local, multicast, and reserved IP ranges (plus `localhost`, `.local`, decimal integer IPs) are blocked for all passive DNS/TLS lookups.
- **URL-only limits:** Lexical analysis cannot inspect webpage HTML, DOM impersonation, or client-side JavaScript redirects.
- **Risk thresholds:** `0–34` Likely Legitimate (`SAFE`), `35–64` Suspicious (`SUSPICIOUS`), `65–100` Potential Phishing (`PHISHING`).

---

## 9. Deployment Notes

- **Backend:** Deploy FastAPI with `uvicorn app.main:app --host 0.0.0.0 --port $PORT`. Set `DATABASE_URL` to a managed PostgreSQL instance and run `alembic upgrade head`. Restrict `CORS_ORIGINS` to your production frontend origin.
- **Frontend:** Deploy `frontend/` to Vercel or any Node host with `NEXT_PUBLIC_API_BASE_URL` pointing to your deployed backend URL.
