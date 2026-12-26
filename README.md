# AI Score Predictor

A Flask + Scikit-learn web application that predicts student exam scores from **study hours** and **sleep hours**, with authenticated user accounts and prediction history stored in SQLite.

![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Web_App-000000?style=flat-square&logo=flask&logoColor=white)
![Scikit-learn](https://img.shields.io/badge/Scikit--learn-LinearRegression-F7931E?style=flat-square&logo=scikit-learn&logoColor=white)

---

## Overview

- **ML Model (`model.py`):** Uses `sklearn.linear_model.LinearRegression` trained on an **8-row demonstration dataset** (`study_hours`, `sleep_hours` → `score`). Intended as a learning/demo project rather than a production academic predictor.
- **Authentication:** Uses Werkzeug's `generate_password_hash()` and `check_password_hash()` for password storage and verification. Duplicate usernames are rejected with HTTP `409`.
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
| `DATABASE_PATH` | No | `users.db` | Optional override for the SQLite database file path. |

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
