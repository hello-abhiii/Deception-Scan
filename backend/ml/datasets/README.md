# Dataset Documentation — Deception Scan

## Primary Dataset: PhiUSIIL Phishing URL Dataset

- **Source:** UCI Machine Learning Repository (Dataset ID `967`)
- **URL:** https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website
- **Creators:** Arvind Prasad & Shalini Chandra (2024)
- **Donated:** March 3, 2024
- **License:** Creative Commons Attribution 4.0 International (CC BY 4.0)
- **Usage:** Permits sharing, redistribution, and adaptation with appropriate attribution.
- **Expected Raw Size:** ~235,795 records (134,850 legitimate, 100,945 phishing — exact counts verified after preprocessing and deduplication in `backend/ml/evaluation/dataset_report.json`).

### Important Label Convention Note
In the original UCI PhiUSIIL CSV:
- `label = 1` means **legitimate**
- `label = 0` means **phishing**

During preprocessing (`backend/ml/preprocessing/preprocess.py`), Deception Scan **normalizes** labels to the standard binary classification convention:
- `target = 1` -> **phishing**
- `target = 0` -> **legitimate**

### Why We Re-Extract Our Own Features
The raw PhiUSIIL CSV includes webpage source-code features that would require fetching untrusted HTML live. Deception Scan deliberately uses **only** the raw `URL` column and `label` column, extracting lexical/structural URL features via `backend/ml/features/url_features.py`. That guarantees:
1. The exact same feature pipeline runs during training and live inference.
2. Live scans never execute or fetch untrusted webpage content.
3. No training/serving skew.

### Manual Download Instructions (if automatic download fails)
1. Visit https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website
2. Download the ZIP archive and extract `PhiUSIIL_Phishing_URL_Dataset.csv`
3. Place it at:
   `backend/ml/datasets/PhiUSIIL_Phishing_URL_Dataset.csv`
4. Run preprocessing & training:
   ```bash
   backend/.venv/bin/python -m ml.preprocessing.preprocess
   backend/.venv/bin/python -m ml.training.train
   ```

Raw CSV files are excluded from Git via `.gitignore` to keep the repository lightweight.
