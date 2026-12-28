# Deception Scan — Architecture Overview

## High-Level Data Flow

```mermaid
flowchart LR
    U[User / Browser] -->|Submit URL| FE["Next.js Frontend\n(App Router + TypeScript)"]
    FE -->|REST JSON| API["FastAPI Backend\n(Validation + Rate Limit + SSRF Guard)"]
    API --> FEAT["URL Feature Extractor\n(Shared with ML Training)"]
    FEAT --> ML["ML Classifier + Explainability\n(Joblib Model + SHAP)"]
    API --> NET["Passive Domain Analyzer\n(DNS / TLS, SSRF-Protected)"]
    API --> TI["Threat Intelligence Service\n(Optional Providers + Cache)"]
    ML --> SCORE["Risk Aggregator\n(Classification + 0-100 Score + Explanations)"]
    NET --> SCORE
    TI --> SCORE
    SCORE --> DB[("SQLite / PostgreSQL\n(SQLAlchemy + Alembic)")]
    SCORE --> API
    API -->|Structured Assessment JSON| FE
```

## Core Design Principles

1. **Single feature-extraction pipeline**: `backend/ml/features/url_features.py` is imported by both offline training and live API inference to prevent training/serving skew.
2. **Honest risk scoring**: The platform classifies URLs into `SAFE`, `SUSPICIOUS`, or `PHISHING` (displayed as *Likely Legitimate*, *Suspicious*, *Potential Phishing*). External lookup failures are reported as `unavailable` and never treated as evidence of safety.
3. **SSRF-safe passive inspection**: Submitted URLs are never rendered or executed server-side. Any DNS/TLS check validates resolved IP addresses and blocks loopback, private, link-local, multicast, and reserved ranges.
4. **Decoupled database layer**: SQLAlchemy ORM + Alembic migrations keep the schema portable from SQLite to PostgreSQL via `DATABASE_URL`.
5. **Clear metric separation**: Historical dataset evaluation metrics (`/api/model/performance`) are stored and displayed separately from live application scan statistics (`/api/dashboard/stats`).
