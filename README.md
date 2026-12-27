# AI Score Predictor

A Flask + Scikit-learn web application that predicts student exam scores from **study hours** and **sleep hours**, with authenticated user accounts and prediction history stored in SQLite.

![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Web_App-000000?style=flat-square&logo=flask&logoColor=white)
![Scikit-learn](https://img.shields.io/badge/Scikit--learn-LinearRegression-F7931E?style=flat-square&logo=scikit-learn&logoColor=white)

---

## Overview

- **ML Model (`model.py`):** Uses `sklearn.linear_model.LinearRegression` trained on an **8-row demonstration dataset** (`study_hours`, `sleep_hours` → `score`). Intended as a learning/demo project rather than a production academic predictor.
- **Authentication & Hardening:**
  - Werkzeug `generate_password_hash()` and `check_password_hash()` for password storage and verification.
  - Database-level `UNIQUE` constraint (and unique index) on `users.username`; startup fails loudly with `RuntimeError` if a pre-existing database contains duplicate usernames. Duplicate signups return HTTP `409`.
  - Per-session CSRF protection on `/signup`, `/login`, `/logout`, and `/predict` (UTF-8 byte comparison via `hmac.compare_digest`).
  - Bounded, atomic thread-safe sliding-window login rate limiting (`5` failed attempts per `15` minutes per `(IP, username)`, `20` per `15` minutes per IP; slots are atomically reserved under the lock before password verification and rolled back on success or unexpected errors; periodic global pruning of expired keys and a `10,000`-key cap per bucket that never evicts any unexpired failure entry — partial or locked — and fails closed with HTTP `429` and `Retry-After` when full). *Note: in-memory limiter is per-process and resets on restart; on reverse-proxy hosts (e.g., Render/Railway), configure Werkzeug `ProxyFix` with the exact trusted proxy hop count or enforce rate limiting at the proxy rather than trusting `X-Forwarded-For` directly.*
  - Hardened session cookies (`HttpOnly=True`, `SameSite=Lax`, `Secure=True` in production or when `SESSION_COOKIE_SECURE=1`) and session regeneration on login.
  - Strict `/predict` input validation (valid JSON, finite numeric values, `0–24` hours/day, score clamped to `0–100`) returning HTTP `400` instead of `500`.
- **Database:** Local SQLite database (`users.db` by default, configurable via `DATABASE_PATH`). Database connections are opened and closed safely with `contextlib.closing`.

---

## Features

- User signup, login, and logout with hashed passwords
- Protected dashboard, predictor page, and `/predict` JSON API (`401` when unauthenticated)
- Prediction history saved per user and displayed on `/profile`
- Dark mode toggle and Chart.js bar visualization

---

## Configuration

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `SECRET_KEY` | **Yes in production** | Random temporary hex key (development only) | Flask session signing key. Startup raises `RuntimeError` if missing when running in production (`APP_ENV`/`FLASK_ENV`/`ENV=production`, `RENDER`, `DYNO`, `RAILWAY_ENVIRONMENT`, or under `gunicorn`). |
| `FLASK_DEBUG` | No | `false` | Set to `1`/`true`/`yes` only for local debugging. |
| `SESSION_COOKIE_SECURE` | No | `true` in production, `false` in dev | Set to `1`/`true`/`yes` when serving over HTTPS locally. |
| `DATABASE_PATH` | No | `users.db` | Optional override for the SQLite database file path. On Render, mount a Persistent Disk and point this to a path on the disk (e.g., `/var/data/users.db`). |
| `DATABASE_TIMEOUT` | No | `10` | SQLite connection timeout and `busy_timeout` (in seconds). |
| `TRUSTED_PROXY_COUNT` | No | `0` | Exact number of trusted reverse-proxy hops (e.g., `1` on Render) to enable Werkzeug `ProxyFix` for client IP rate limiting and scheme detection. Leave `0` when not behind a known proxy. |

---

## Running Locally

```bash
git clone https://github.com/babaazmath1-hub/ai-score-predictor.git
cd ai-score-predictor
pip install -r requirements.txt
python app.py
```

For production WSGI serving (matches `Procfile`):

```bash
export SECRET_KEY="your-strong-random-secret"
gunicorn app:app
```

---

## Legacy Plaintext Account Note

Previous versions of this repository stored passwords in plaintext. Those legacy rows are **not** accepted by `check_password_hash()` (login safely returns failure with no error).

To regain access to a legacy account locally without exposing the old password:
- **Re-register:** Sign up again with a new username/password via `/signup`, **or**
- **Secure reset (preserve history):** Set a fresh hashed password interactively using `werkzeug.security.generate_password_hash(getpass.getpass())` and update that user's `password` column directly in your local SQLite database — never commit `users.db` back to Git.

---

## Project Structure

```text
ai-score-predictor/
├── app.py               # Flask app, auth, API routes, SQLite helper
├── model.py             # LinearRegression demo model (8-row sample dataset)
├── Procfile             # Gunicorn start command
├── requirements.txt     # Python dependencies
├── static/              # CSS and JavaScript
└── templates/           # Jinja2 HTML templates
```

---

## Author

**Shaik Baba Azmath** (`babaazmath1-hub`)

- **Portfolio:** https://azmath-portfolio.vercel.app/
- **GitHub:** https://github.com/babaazmath1-hub
- **LinkedIn:** https://www.linkedin.com/in/baba-azmath
