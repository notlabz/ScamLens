# ScamLens

ScamLens is a full-stack, AI-assisted cybersecurity web application for analyzing suspicious messages and URLs. It provides risk scores, classifications, warning signs, explanations, recommendations, private scan history, and a real data dashboard.

## Technology Stack

- React 19, Vite, Chart.js, Lucide icons
- Flask, Flask-SQLAlchemy, Flask-Limiter, Flask-CORS
- SQLite for local development; optional MySQL
- bcrypt password hashing
- Signed bearer tokens
- Google Gen AI Python SDK (`google-genai`) with Gemini structured output
- Optional Google Safe Browsing API

## Features

- Responsive landing page and authentication
- Protected dashboard with live database statistics
- SMS, WhatsApp, email, and general message analysis
- URL heuristics without visiting arbitrary submitted URLs
- Hybrid rule + Gemini analysis, with explicit rules-only mode when Gemini is unavailable
- Stable repeated-message results through configuration-keyed Gemini caching
- Four final assessments: Safe, Suspicious, Dangerous, and Insufficient evidence
- Scan history, filtering, details, deletion, and profile settings
- Feedback collection
- CORS, input limits, authentication checks, SQLAlchemy ORM, and rate limiting

## Project Structure

```text
frontend/                 React user interface
backend/app/              Flask application package
backend/app/routes/       Authentication and scan APIs
backend/app/models.py     SQLAlchemy models
backend/app/detection/    Rule-based message and URL checks
backend/app/services/     LLM and reputation integrations
backend/tests/            Pytest API tests
docs/                     Capstone documentation
```

## Local Setup

### 1. Backend

```powershell
cd C:\Users\ASUS\Desktop\ScanLens\backend
C:/Users/ASUS/AppData/Local/Python/pythoncore-3.14-64/python.exe -m pip install -r requirements.txt
C:/Users/ASUS/AppData/Local/Python/pythoncore-3.14-64/python.exe run.py
```

Backend: `http://localhost:5000`

If upgrading an existing MySQL database, apply `backend/migrations/0002_expand_scan_classification.sql` once before starting the updated backend. It only widens the classification column; existing scan rows are preserved. SQLite does not require this migration.

### 2. Frontend

Open a second terminal:

```powershell
cd C:\Users\ASUS\Desktop\ScanLens\frontend
npm install
npm run dev
```

Frontend: `http://localhost:5173`

### 3. Environment Variables

Copy `backend/.env.example` to `backend/.env`. Gemini configuration:

- `GEMINI_API_KEY`: enables Gemini analysis. Obtain a key at https://aistudio.google.com/app/apikey.
- `GEMINI_MODEL`: model name; defaults to `gemini-3.5-flash-lite`.
- `GEMINI_TIMEOUT_MS`: request timeout in milliseconds.
- `HYBRID_RULE_WEIGHT` and `HYBRID_AI_WEIGHT`: normalized fusion weights.
- `RISK_SUSPICIOUS_THRESHOLD` and `RISK_DANGEROUS_THRESHOLD`: final risk boundaries.
- `GOOGLE_SAFE_BROWSING_API_KEY`: enables reputation matching for URLs.
- `MYSQL_USER` and related variables: enables MySQL; otherwise SQLite `backend/scamlens.db` is used.
- `SECRET_KEY` and `JWT_SECRET`: replace for deployment.

## Real AI Configuration

Every message scan runs the rule detector and independently calls Gemini when the key is configured. The fusion service combines both outputs and stores each engine's score/findings in `scan_results.details_json`. Gemini runs at temperature zero; successful results are cached against message, model, prompt, key fingerprint, and risk thresholds, and repeated scans by the same user reuse persisted AI analysis for matching configuration. Safe requires positive benign-context evidence; a lack of scam indicators alone is reported as Insufficient evidence. If Gemini is unavailable, the UI clearly reports rules-only mode. If both engines fail, the API returns `503` rather than inventing a result.

Set these in `backend/.env`:

```text
GEMINI_API_KEY=your_key_from_google_ai_studio
GEMINI_MODEL=gemini-3.5-flash-lite
```

Never place keys in React source code or commit `.env`. Only the submitted message text (not the user's name or email) is sent to Gemini for analysis. Submitted text is explicitly treated as untrusted data.

## Demonstration

1. Open `http://localhost:5173`.
2. Create an account from **Create account**.
3. Open **Message scan** and enter: `URGENT: verify your account by sending your OTP and bank password now to receive a reward.`
4. Open **URL scan** and enter: `http://login-bank-verify.xyz/account`.
5. View the live dashboard and private scan history.

## API Summary

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/auth/register` | Register user |
| POST | `/api/auth/login` | Login and receive bearer token |
| GET/PATCH | `/api/auth/me` | Profile data/update |
| POST | `/api/scan/message` | Analyze message |
| POST | `/api/scan/url` | Analyze URL safely |
| GET | `/api/dashboard` | Live dashboard statistics |
| GET | `/api/history?type=all|message|url` | Private scan history |
| GET/DELETE | `/api/scans/<id>` | Detail/delete own scan |
| DELETE | `/api/history` | Delete own history |
| POST | `/api/feedback` | Submit scan feedback |

## Testing

```powershell
cd backend
C:/Users/ASUS/AppData/Local/Python/pythoncore-3.14-64/python.exe -m pytest -q
```

Frontend:

```powershell
cd frontend
npm run build
npm run lint
```

## Security and Limitations

ScamLens does not visit submitted URLs, so arbitrary links cannot trigger server-side SSRF requests. URL reputation is only checked through Google Safe Browsing when an API key is configured. Hybrid and fallback results are heuristic assistance, not a guarantee or a substitute for professional security review. No detection accuracy is claimed without a labeled evaluation dataset. MySQL credentials, secrets, and API keys must be set securely outside source control in deployment.
