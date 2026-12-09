# ScamLens Capstone Documentation

## Project Abstract

ScamLens is a hybrid web platform that independently analyzes each submitted message with a contextual rule engine and Google Gemini, then fuses the results into an explainable assessment. It provides risk score, classification, findings, matched phrases, explanation, and safety recommendations. It also supports private accounts, persistent scan history, dashboard analytics, and optional Google Safe Browsing for URL scans. It is intended for educational awareness, not as a replacement for professional security tools.

## Problem Statement

Users frequently encounter SMS, WhatsApp, email, and online link scams. Rapidly changing social-engineering tactics make suspicious content difficult to recognize. Existing users need a simple tool that explains likely risks before they share sensitive data or make payments.

## Objectives

1. Provide accessible scam detection.
2. Analyze message language and URL structure.
3. Generate understandable risk scores and recommendations.
4. Preserve private user scan history.
5. Demonstrate secure authentication and database design.
6. Keep core analysis operational without paid API credentials.

## Proposed System

The React frontend sends authenticated requests to Flask REST endpoints. Flask validates inputs and runs the rule engine and Gemini independently for each message scan. A fusion service combines scores and evidence. Individual engine payloads and the final assessment are stored in the existing `details_json` result column, preserving existing tables. The backend supports SQLite or MySQL.

## System Architecture

```mermaid
flowchart LR
    U[Browser / React UI] -->|HTTPS in production| A[Flask REST API]
    A -->|SQLAlchemy| D[(SQLite or MySQL)]
    A -->|Independent rules| R[Rule Engine]
    A -->|Structured analysis| L[Google Gemini]
    R --> F[Hybrid Fusion]
    L --> F
    F -->|Final + engine breakdown| D
    A -->|Optional API| G[Google Safe Browsing]
```

## Database Schema

### users

- `id`: integer primary key
- `name`: string
- `email`: unique string
- `password_hash`: bcrypt hash
- `created_at`: timestamp

### scans

- `id`: integer primary key
- `user_id`: foreign key to users
- `scan_type`: message or url
- `submitted_content`: text
- `risk_score`: integer 0–100
- `classification`: Safe, Suspicious, Dangerous, or Insufficient evidence
- `analysis_mode`: identifies fallback or AI-assisted mode
- `created_at`: timestamp

### scan_results

- `id`: integer primary key
- `scan_id`: unique foreign key to scans
- `category`: result category
- `explanation`: text
- `indicators_json`: JSON array
- `recommendations_json`: JSON array
- `details_json`: JSON object containing rule result, Gemini result/status, hybrid rationale, summary, and matched phrases

### user_feedback

- `id`: integer primary key
- `user_id`: foreign key
- `scan_id`: optional foreign key
- `is_accurate`: boolean
- `comment`: text
- `created_at`: timestamp

## API Documentation

All protected endpoints require `Authorization: Bearer <token>`.

- `POST /api/auth/register`: name, email, password. Creates account and returns token.
- `POST /api/auth/login`: email, password. Returns token and profile.
- `GET /api/auth/me`: returns current profile.
- `PATCH /api/auth/me`: updates name.
- `POST /api/scan/message`: `{ "content": "..." }`.
- `POST /api/scan/url`: `{ "url": "https://..." }`.
- `GET /api/dashboard`: live totals and recent scans.
- `GET /api/history?type=all|message|url`: records owned by current user.
- `GET /api/scans/<id>`: one owned record.
- `DELETE /api/scans/<id>`: delete one owned record.
- `DELETE /api/history`: delete all owned records.
- `POST /api/feedback`: optional scan ID, accuracy boolean, comment.

## Testing

The automated suite verifies application health, registration/login, authentication, message and URL scanning, scan history, and user data isolation. Hybrid tests cover scam/legitimate and ambiguous messages, identical-input cache consistency, model-configuration cache invalidation, payment/support-link patterns, mocked structured Gemini responses, engine disagreement, failure behavior, score thresholds, and persistence. Tests do not make paid Gemini calls. Run from `backend/` with pytest.

Manual verification should cover mobile and desktop layouts, invalid registration, invalid login, message risk levels, URL malformed input, history filtering, individual deletion, full history deletion, and profile editing.

## Security Considerations

- Passwords are bcrypt-hashed.
- Bearer tokens are signed and time-limited.
- SQLAlchemy parameterizes database queries.
- Scan history is filtered by the authenticated user ID.
- Submitted URLs are parsed and reputation-checked but never visited by the backend.
- Gemini API credentials remain in `backend/.env` and are never exposed in frontend code.
- Submitted message content is treated as untrusted data, isolated from system instructions, and is the only user content sent to Gemini.
- Gemini output is schema-validated and sanitized before it contributes to fusion.
- Input lengths and content types are validated.
- CORS is restricted using `CORS_ORIGINS`.
- Flask-Limiter provides basic request throttling.

## Known Limitations

- A production deployment needs HTTPS and stronger token revocation/session controls.
- Heuristic URL checks can generate false positives or negatives.
- Gemini and Google Safe Browsing require external credentials and network access.
- Gemini output is validated, but model interpretation is not proof of actual maliciousness.
- No detection accuracy is claimed without evaluation on a representative, labeled dataset.
- The application does not perform malware downloads or active URL browsing.

## Viva Summary

ScamLens is implemented as a client-server application. Its frontend renders public and protected experiences. The backend owns authentication, database transactions, independent rules and Gemini analysis, and result fusion. SQLite is used locally and MySQL can be configured. Without Gemini credentials it remains usable in rules-only mode and identifies that state; mocked tests validate the live Gemini request/response path without calling paid APIs.
