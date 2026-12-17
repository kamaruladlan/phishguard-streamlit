# PhishGuard: Phishing URL Detector

BICS 2303 Intelligent Systems, Group 4.

PhishGuard checks the text of a URL (it never opens the website) and estimates how likely it is to be a phishing link. The model was trained on the PhiUSIIL Phishing URL Dataset (UCI) using 25 lexical URL features.

> Academic prototype. A "legitimate" verdict is not a guarantee that a link is safe.

## Files

| File | Purpose |
|------|---------|
| `app.py` | Streamlit web app |
| `url_features.py` | Feature extractor (same code used for training) |
| `phishing_model.pkl` | Trained model (saved with scikit-learn 1.10.0) |
| `feature_names.pkl` | Feature order expected by the model |
| `requirements.txt` | Pinned package versions |

## Run locally

Needs Python 3.12 or newer (scikit-learn 1.10 requires it).

```bash
pip install -r requirements.txt
streamlit run app.py
```

## Deploy on Streamlit Community Cloud

1. Sign in at https://share.streamlit.io with GitHub.
2. Click **Create app**, choose this repository, branch `main`, main file `app.py`.
3. Under **Advanced settings**, set Python to **3.12**.
4. Click **Deploy**.
