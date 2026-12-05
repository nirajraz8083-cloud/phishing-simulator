# Phishing Awareness Simulator

Flask web app that checks a suspicious link or e-mail, explains every red flag, and teaches with a quiz.

## Run (VS Code)
```bash
python -m venv .venv
.venv\Scripts\activate          # Windows   (Linux/Mac: source .venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env          # Linux/Mac: cp .env.example .env
python app.py
```
Open http://127.0.0.1:5000. Admin login: `admin` / `admin123` (change in `.env`).

## API keys (optional)
Put `VT_API_KEY` (VirusTotal) and `GSB_API_KEY` (Google Safe Browsing) in `.env`. Without them the app still works using its own rule-based checks; the result page shows which services were used. Keys stay on the server only.

## Files
| File | Purpose |
|---|---|
| `app.py` | routes: login, checker, history, tips, quiz, admin |
| `checker.py` | parsing, red-flag rules, risk score (Safe / Suspicious / Phishing) |
| `external.py` | VirusTotal, Safe Browsing, SPF/DMARC DNS lookups (fail soft) |
| `explanations.py` | the "Why was this flagged?" text, points, word lists |
| `database.py` | SQLite schema + seed tips and 8 fictitious quiz questions |
| `templates/`, `static/` | Bootstrap pages |

## Scoring
Each red flag adds points (see `explanations.py`), capped at 100: under 25 Safe, 25-59 Suspicious, 60+ Phishing.
