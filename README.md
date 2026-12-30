# 🛡️ Deception Scan
### AI-Powered Phishing & Fake Website Detection Platform

Deception Scan is a full-stack cybersecurity platform designed to identify potentially malicious URLs, phishing websites, and suspicious domains using Machine Learning, Explainable AI (XAI), and passive security analysis.

The platform analyzes submitted URLs using a trained ML classifier, 32 lexical and structural features, SHAP-based explanations, passive DNS/TLS checks, and optional Threat Intelligence integrations.

It provides users with an understandable risk assessment through an interactive dashboard, detailed scan reports, and historical analytics.

> **Disclaimer:** Deception Scan provides risk assessments, not absolute security guarantees. Machine learning models may produce false positives and false negatives. A SAFE classification does not guarantee that a website is harmless.

---

## ✨ Key Features

### 🤖 Machine Learning-Based Detection
- Trains and evaluates multiple ML algorithms:
  - Logistic Regression
  - Random Forest
  - HistGradientBoosting
  - XGBoost
- Uses the publicly available PhiUSIIL Phishing URL Dataset.
- Extracts 32 lexical and structural URL features.
- Prevents domain and URL leakage between training and testing datasets.
- Selects the best-performing model using a phishing-focused evaluation metric.

### 🔍 Explainable AI (XAI)
- Integrates SHAP TreeExplainer for model interpretability.
- Identifies URL characteristics influencing predictions.
- Provides feature-level explanations for phishing and legitimate classifications.
- Uses standardized deviation explanations as a fallback when SHAP explanations are unavailable.

### 🔐 Secure Passive Domain Analysis
- Performs passive DNS and TLS metadata checks.
- Does not open, render, or execute submitted URLs.
- Includes SSRF protection against:
  - Localhost and loopback addresses.
  - Private IP ranges.
  - Link-local addresses.
  - Multicast and reserved IP ranges.
  - Local domain names and alternative IP representations.

### 🌐 Threat Intelligence Integration
Optional integrations with:
- Google Safe Browsing API v4.
- PhishTank.

Features include:
- Threat intelligence matching.
- Provider availability reporting.
- In-memory TTL caching.
- Graceful handling of unavailable providers and API errors.

### 📊 Dashboard & Analytics
- Real-time scan statistics.
- Scan history and search.
- Classification-based filtering.
- Daily scanning activity.
- Top threat indicators.
- Individual scan reports.
- Model performance visualizations.

### 💾 Database & Persistence
- SQLAlchemy ORM.
- Alembic database migrations.
- SQLite for local development.
- PostgreSQL-ready configuration for production.
- Persistent URL scan history and analytics.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[User / Browser] --> B[Next.js Frontend]
    B --> C[FastAPI Backend]

    C --> D[Input Validation]
    D --> E[Rate Limiting & SSRF Guard]

    E --> F[URL Feature Extractor]
    E --> G[Passive Domain Analyzer]
    E --> H[Threat Intelligence Service]

    F --> I[ML Classifier]
    I --> J[SHAP Explainability]

    G --> K[Risk Aggregator]
    H --> K
    J --> K

    K --> L[Risk Classification & Score]
    L --> M[(SQLite / PostgreSQL)]
    L --> B
```

---

## 🛠️ Technology Stack

| Category | Technologies |
|---|---|
| Frontend | Next.js 15, React 19, TypeScript |
| Styling | Tailwind CSS |
| UI & Animation | Framer Motion, Lucide React |
| Visualization | Recharts |
| Backend | Python 3.14, FastAPI |
| Validation | Pydantic v2 |
| ML | Scikit-learn, XGBoost |
| Explainable AI | SHAP |
| Data Processing | Pandas, NumPy |
| Domain Analysis | DNSPython, TLDExtract |
| HTTP Client | HTTPX |
| Database | SQLite, PostgreSQL |
| ORM | SQLAlchemy |
| Migrations | Alembic |
| Testing | Pytest |
| Model Persistence | Joblib |

---

## 🧠 Machine Learning Pipeline

Deception Scan uses the **PhiUSIIL Phishing URL Dataset** from the UCI Machine Learning Repository.

**Dataset:** [PhiUSIIL Phishing URL Dataset — UCI](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)

**License:** CC BY 4.0

### Dataset Overview

| Metric | Value |
|---|---:|
| Raw records | 235,795 |
| Valid URLs | 235,787 |
| Deduplicated URLs | 235,348 |
| Phishing URLs | 100,498 |
| Legitimate URLs | 134,850 |
| Extracted features | 32 |

### Label Normalization

The original dataset uses:
- `1` = Legitimate
- `0` = Phishing

Deception Scan normalizes these labels to:
- `1` = Phishing
- `0` = Legitimate

### Leakage Prevention

The dataset is divided using `StratifiedGroupKFold` with five folds.

Registered domains (eTLD+1) are grouped to prevent URLs belonging to the same domain from appearing in both training and testing datasets.

| Metric | Training | Testing |
|---|---:|---:|
| Records | 188,278 | 47,070 |
| Unique domains | 140,404 | 35,103 |

- Domain overlap: **0**
- URL overlap: **0**

### Model Comparison

All models are evaluated on the same held-out test set.

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 99.54% | 99.89% | 99.03% | 99.46% | 99.77% | 99.82% |
| Random Forest | 99.76% | 99.96% | 99.48% | 99.72% | 99.85% | 99.89% |
| HistGradientBoosting | 99.75% | 99.92% | 99.50% | 99.71% | 99.87% | 99.89% |
| **XGBoost** | **99.76%** | **99.92%** | **99.52%** | **99.72%** | **99.84%** | **99.88%** |

**Selected Model:** XGBoost

Selection prioritizes phishing detection performance using:

`0.45 × F1 + 0.30 × Recall + 0.15 × PR-AUC + 0.10 × Precision`

> **Important:** These benchmark results are specific to the PhiUSIIL dataset. Dataset characteristics may contribute to high evaluation scores. Real-world phishing websites can use HTTPS, URL shorteners, and compromised legitimate domains. Consequently, live detection performance may be lower.

---

## 📁 Project Structure

```text
deception-scan/
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── database/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   └── main.py
│   │
│   ├── ml/
│   │   ├── datasets/
│   │   ├── features/
│   │   │   └── url_features.py
│   │   ├── preprocessing/
│   │   ├── training/
│   │   └── models/
│   │
│   ├── tests/
│   │   └── test_deceptionscan.py
│   │
│   ├── alembic/
│   ├── requirements.txt
│   └── .env.example
│
├── frontend/
│   ├── app/
│   ├── components/
│   ├── hooks/
│   ├── lib/
│   ├── public/
│   ├── package.json
│   └── tsconfig.json
│
├── .gitignore
└── README.md
```

---

## ⚙️ Installation & Setup

### Prerequisites

Make sure the following are installed:

- Python 3.14
- Node.js and npm
- Git
- SQLite

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/deception-scan.git

cd deception-scan
```

### 2. Configure Environment Variables

```bash
cp backend/.env.example backend/.env
```

Configure the environment variables as required.

```env
DATABASE_URL=sqlite:///./deceptionscan.db

GOOGLE_SAFE_BROWSING_API_KEY=

PHISHTANK_API_KEY=

CORS_ORIGINS=http://localhost:3000
```

Threat intelligence API keys are optional. Without them, the platform reports the corresponding providers as unavailable.

### 3. Backend Setup

Navigate to the backend directory:

```bash
cd backend
```

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

**macOS / Linux**

```bash
source .venv/bin/activate
```

**Windows**

```bash
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Apply database migrations:

```bash
alembic upgrade head
```

Start the FastAPI server:

```bash
uvicorn app.main:app --reload --port 8000
```

Backend API documentation:

http://localhost:8000/docs

### 4. Frontend Setup

Open a separate terminal:

```bash
cd frontend
```

Install dependencies:

```bash
npm install
```

Create the frontend environment file:

```env
NEXT_PUBLIC_API_BASE_URL=http://localhost:8000
```

Start the development server:

```bash
npm run dev
```

Open:

http://localhost:3000

---

## 🔌 REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Backend and service health |
| POST | `/api/scan` | Analyze a submitted URL |
| GET | `/api/scans` | Retrieve paginated scan history |
| GET | `/api/scans/{id}` | Retrieve an individual scan report |
| DELETE | `/api/scans/{id}` | Delete an individual scan |
| DELETE | `/api/scans` | Clear scan history |
| GET | `/api/dashboard/stats` | Dashboard analytics |
| GET | `/api/model/info` | Active model information |
| GET | `/api/model/performance` | Model evaluation results |
| GET | `/api/model/plots/{name}` | Retrieve evaluation plots |

### Example: Submit a URL for Analysis

**Request**

```http
POST /api/scan
Content-Type: application/json
```

```json
{
  "url": "https://example.com"
}
```

The API returns a structured assessment containing the classification, risk score, ML prediction, explanation, passive analysis, and available threat intelligence results.

*Refer to the interactive Swagger documentation at `/docs` for the exact response schema.*

---

## 🚦 Risk Classification

Deception Scan converts the aggregated risk assessment into three categories.

| Risk Score | Classification | Meaning |
|---|---|---|
| 0–34 | 🟢 SAFE | Likely Legitimate |
| 35–64 | 🟡 SUSPICIOUS | Requires Further Investigation |
| 65–100 | 🔴 PHISHING | Potential Phishing |

The risk score is an assessment, not a probability guarantee.

---

## 🧪 Testing

### Backend Tests

Run the complete backend test suite:

```bash
PYTHONPATH=backend backend/.venv/bin/pytest backend/tests/test_deceptionscan.py -v
```

The test suite covers:

- Machine learning feature extraction.
- Model prediction and evaluation.
- API validation.
- Database operations.
- Threat intelligence integrations.
- SSRF protection and security checks.

**Current test coverage:** 23 tests.

### Frontend Validation

```bash
cd frontend

npm run typecheck

npm run build
```

---

## 🔒 Security & Limitations

Security is a core component of Deception Scan.

### Security Measures

- Submitted URLs are never actively browsed or executed.
- SSRF protection is applied before passive DNS/TLS checks.
- Private and reserved network addresses are blocked.
- API input validation is performed using Pydantic.
- Rate limiting helps prevent excessive scanning requests.
- Threat intelligence integrations handle provider errors gracefully.

### Known Limitations

- URL-based analysis cannot inspect webpage HTML or DOM content.
- Client-side JavaScript redirects cannot be evaluated through lexical URL analysis.
- Legitimate websites may occasionally be flagged as suspicious.
- Sophisticated phishing URLs may evade detection.
- External threat intelligence providers may be unavailable.
- Benchmark performance does not guarantee equivalent real-world performance.

---

## 🚀 Deployment

### Backend Deployment

Deploy the FastAPI application using:

```bash
uvicorn app.main:app --host 0.0.0.0 --port $PORT
```

Configure:

- `DATABASE_URL` with a managed PostgreSQL database.
- `CORS_ORIGINS` with the production frontend origin.
- Optional threat intelligence API credentials.

Apply migrations:

```bash
alembic upgrade head
```

### Frontend Deployment

The Next.js frontend can be deployed using Vercel or another compatible Node.js hosting provider.

Configure:

```env
NEXT_PUBLIC_API_BASE_URL=https://your-backend-domain.com
```

Ensure the backend allows requests from the deployed frontend origin.

---

## 🔮 Future Enhancements

Potential improvements include:

- Browser extension for real-time URL risk assessment.
- Integration with additional threat intelligence providers.
- Improved detection of URL shorteners and redirect chains.
- Domain reputation and certificate-age analysis.
- Advanced model monitoring and retraining.
- More comprehensive explainability reports.
- Exportable PDF security reports.
- User authentication and role-based access control.

---

## 📚 References

1. [PhiUSIIL Phishing URL Dataset — UCI Repository](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
2. [SHAP Documentation](https://shap.readthedocs.io/)
3. [FastAPI Documentation](https://fastapi.tiangolo.com/)
4. [Scikit-learn Documentation](https://scikit-learn.org/stable/)
5. [XGBoost Documentation](https://xgboost.readthedocs.io/)
6. [Google Safe Browsing API](https://developers.google.com/safe-browsing)
7. [PhishTank](https://phishtank.org/)
8. [Next.js Documentation](https://nextjs.org/docs)

---

## 👨‍💻 Author

**Abhinav Chaudhary**

- GitHub: [@hello-abhiii](https://github.com/hello-abhiii)
- LinkedIn: [Abhinav Chaudhary](https://linkedin.com/in/abhinav-chaudhary-8622b838b)

---

## ⭐ Support

If you find Deception Scan interesting or useful, consider giving the repository a star ⭐.

Contributions, suggestions, and feedback are welcome!

**Deception Scan — Detect Deception. Browse with Awareness.**
