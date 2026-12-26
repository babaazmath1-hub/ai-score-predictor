from contextlib import closing
import hmac
import math
import os
import secrets
import sqlite3
import sys
import threading
import time

from flask import Flask, render_template, request, redirect, session, jsonify
import pandas as pd
from werkzeug.security import check_password_hash, generate_password_hash

from model import train_model


def is_production_env():
    env_name = (
        os.environ.get("APP_ENV")
        or os.environ.get("FLASK_ENV")
        or os.environ.get("ENV")
        or ""
    ).strip().lower()
    if env_name == "production":
        return True
    if any(os.environ.get(var) for var in ("RENDER", "DYNO", "RAILWAY_ENVIRONMENT")):
        return True
    if "gunicorn" in os.path.basename(sys.argv[0]).lower():
        return True
    return False


def resolve_secret_key():
    secret_key = os.environ.get("SECRET_KEY")
    if secret_key:
        return secret_key
    if is_production_env():
        raise RuntimeError(
            "SECRET_KEY environment variable must be set in production."
        )
    return secrets.token_hex(32)


app = Flask(__name__)
app.secret_key = resolve_secret_key()

# Secure session-cookie configuration
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    is_production_env()
    or os.environ.get("SESSION_COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes")
)

DB_PATH = os.environ.get("DATABASE_PATH", "users.db")

# Login rate-limiting settings (sliding window, bounded per process)
LOGIN_WINDOW_SECONDS = 15 * 60
PRUNE_INTERVAL_SECONDS = 60
MAX_RATE_LIMIT_KEYS = 10_000
MAX_FAILED_PER_USER = 5
MAX_FAILED_PER_IP = 20
_rate_lock = threading.Lock()
_failed_user_attempts = {}
_failed_ip_attempts = {}
_last_prune_at = 0.0

# Load ML model
model = train_model()


# ---------------- CSRF HELPERS ---------------- #
def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def is_valid_csrf():
    expected = session.get("csrf_token")
    if not expected:
        return False
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": get_csrf_token}


# ---------------- RATE-LIMIT HELPERS ---------------- #
def _get_client_ip():
    # Behind a reverse proxy (e.g., Render/Railway), configure Werkzeug ProxyFix
    # with the exact trusted proxy hop count rather than trusting X-Forwarded-For directly.
    return request.remote_addr or "unknown"


def _prune_attempts(bucket, key, now):
    cutoff = now - LOGIN_WINDOW_SECONDS
    entries = bucket.get(key)
    if not entries:
        bucket.pop(key, None)
        return []
    recent = [entry for entry in entries if entry[0] > cutoff]
    if recent:
        bucket[key] = recent
    else:
        bucket.pop(key, None)
    return recent


def _prune_all_expired(now):
    global _last_prune_at
    cutoff = now - LOGIN_WINDOW_SECONDS
    for bucket in (_failed_user_attempts, _failed_ip_attempts):
        for key in list(bucket.keys()):
            recent = [entry for entry in bucket[key] if entry[0] > cutoff]
            if recent:
                bucket[key] = recent
            else:
                bucket.pop(key, None)
    _last_prune_at = now


def _soonest_slot_free_after(bucket, now):
    if not bucket:
        return 1
    # A slot frees up only when its newest timestamp expires past LOGIN_WINDOW_SECONDS.
    soonest_last_ts = min(entries[-1][0] for entries in bucket.values() if entries)
    return max(1, int(LOGIN_WINDOW_SECONDS - (now - soonest_last_ts)))


def _remove_reservation(bucket, key, reservation):
    entries = bucket.get(key)
    if not entries:
        return
    remaining = [entry for entry in entries if entry[1] is not reservation]
    if remaining:
        bucket[key] = remaining
    else:
        bucket.pop(key, None)


def _mark_reservation_failed(bucket, key, reservation):
    entries = bucket.get(key)
    if not entries:
        return
    bucket[key] = [
        (ts, tok, "failed") if tok is reservation else (ts, tok, state)
        for ts, tok, state in entries
    ]


def _clear_settled_user_failures(user_key, reservation):
    entries = _failed_user_attempts.get(user_key)
    if not entries:
        return
    # Preserve other in-flight ("pending") reservations; drop our own token and settled failures.
    remaining = [
        entry for entry in entries
        if entry[1] is not reservation and entry[2] == "pending"
    ]
    if remaining:
        _failed_user_attempts[user_key] = remaining
    else:
        _failed_user_attempts.pop(user_key, None)


def reserve_login_attempt(ip, username):
    """Atomically check rate limits and reserve a failure slot before verifying credentials."""
    now = time.monotonic()
    user_key = (ip, username.lower())
    with _rate_lock:
        pruned_all = False
        if now - _last_prune_at >= PRUNE_INTERVAL_SECONDS:
            _prune_all_expired(now)
            pruned_all = True

        user_attempts = _prune_attempts(_failed_user_attempts, user_key, now)
        ip_attempts = _prune_attempts(_failed_ip_attempts, ip, now)

        if len(user_attempts) >= MAX_FAILED_PER_USER:
            retry_after = max(1, int(LOGIN_WINDOW_SECONDS - (now - user_attempts[0][0])))
            return False, retry_after, None
        if len(ip_attempts) >= MAX_FAILED_PER_IP:
            retry_after = max(1, int(LOGIN_WINDOW_SECONDS - (now - ip_attempts[0][0])))
            return False, retry_after, None

        if user_key not in _failed_user_attempts and len(_failed_user_attempts) >= MAX_RATE_LIMIT_KEYS:
            if not pruned_all:
                _prune_all_expired(now)
                pruned_all = True
                user_attempts = _prune_attempts(_failed_user_attempts, user_key, now)
                ip_attempts = _prune_attempts(_failed_ip_attempts, ip, now)
            if len(_failed_user_attempts) >= MAX_RATE_LIMIT_KEYS:
                return False, _soonest_slot_free_after(_failed_user_attempts, now), None

        if ip not in _failed_ip_attempts and len(_failed_ip_attempts) >= MAX_RATE_LIMIT_KEYS:
            if not pruned_all:
                _prune_all_expired(now)
                pruned_all = True
                user_attempts = _prune_attempts(_failed_user_attempts, user_key, now)
                ip_attempts = _prune_attempts(_failed_ip_attempts, ip, now)
            if len(_failed_ip_attempts) >= MAX_RATE_LIMIT_KEYS:
                return False, _soonest_slot_free_after(_failed_ip_attempts, now), None

        reservation = object()
        user_attempts.append((now, reservation, "pending"))
        ip_attempts.append((now, reservation, "pending"))
        _failed_user_attempts[user_key] = user_attempts
        _failed_ip_attempts[ip] = ip_attempts
        return True, 0, reservation


def _remove_pending_reservation(bucket, key, reservation):
    entries = bucket.get(key)
    if not entries:
        return
    # Never delete an already-committed "failed" entry during rollback.
    remaining = [
        entry for entry in entries
        if not (entry[1] is reservation and entry[2] == "pending")
    ]
    if remaining:
        bucket[key] = remaining
    else:
        bucket.pop(key, None)


def release_login_reservation(ip, username, reservation):
    """Roll back only a still-pending reservation (never deletes committed failures)."""
    if reservation is None:
        return
    user_key = (ip, username.lower())
    with _rate_lock:
        _remove_pending_reservation(_failed_user_attempts, user_key, reservation)
        _remove_pending_reservation(_failed_ip_attempts, ip, reservation)


def complete_login_attempt(ip, username, reservation, succeeded):
    """Finalize a login reservation without erasing other in-flight pending reservations."""
    if reservation is None:
        return
    user_key = (ip, username.lower())
    with _rate_lock:
        if succeeded:
            _clear_settled_user_failures(user_key, reservation)
            _remove_reservation(_failed_ip_attempts, ip, reservation)
        else:
            _mark_reservation_failed(_failed_user_attempts, user_key, reservation)
            _mark_reservation_failed(_failed_ip_attempts, ip, reservation)


# ---------------- DATABASE SETUP ---------------- #
def get_db():
    return closing(sqlite3.connect(DB_PATH))


def init_db():
    with get_db() as conn:
        with conn:
            # Users table with DB-level UNIQUE constraint on username
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT NOT NULL UNIQUE,
                    password TEXT NOT NULL
                )
            """)
            # Ensure UNIQUE index exists on pre-existing tables created without UNIQUE
            try:
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_unique ON users(username)"
                )
            except sqlite3.IntegrityError as exc:
                raise RuntimeError(
                    "Cannot enforce UNIQUE constraint on users.username because duplicate "
                    "usernames already exist in the database. Deduplicate existing rows or "
                    "use a fresh database before starting the app."
                ) from exc

            # History table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS history (
                    username TEXT,
                    study REAL,
                    sleep REAL,
                    prediction REAL
                )
            """)


init_db()


# ---------------- ROUTES ---------------- #

# Landing Page
@app.route('/')
def index():
    return render_template('index.html')


# ---------------- AUTH ---------------- #

# Signup
@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        if not is_valid_csrf():
            return render_template('signup.html', error="Invalid or missing CSRF token."), 403

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            return render_template('signup.html', error="Username and password are required."), 400

        password_hash = generate_password_hash(password)

        try:
            with get_db() as conn:
                with conn:
                    conn.execute(
                        "INSERT INTO users (username, password) VALUES (?, ?)",
                        (username, password_hash)
                    )
        except sqlite3.IntegrityError:
            return render_template('signup.html', error="Username is already registered."), 409

        return redirect('/login')

    return render_template('signup.html')


# Login
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if not is_valid_csrf():
            return render_template('login.html', error="Invalid or missing CSRF token."), 403

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        client_ip = _get_client_ip()

        allowed, retry_after, reservation = reserve_login_attempt(client_ip, username)
        if not allowed:
            response = render_template(
                'login.html',
                error="Too many failed login attempts. Please try again later."
            )
            return response, 429, {"Retry-After": str(retry_after)}

        reservation_finalized = False
        try:
            with get_db() as conn:
                user = conn.execute(
                    "SELECT password FROM users WHERE username=?",
                    (username,)
                ).fetchone()

            if user and check_password_hash(user[0], password):
                complete_login_attempt(client_ip, username, reservation, succeeded=True)
                reservation_finalized = True
                session.clear()
                session['user'] = username
                get_csrf_token()
                return redirect('/dashboard')

            complete_login_attempt(client_ip, username, reservation, succeeded=False)
            reservation_finalized = True
            return render_template('login.html', error="Invalid username or password."), 401
        except Exception:
            if not reservation_finalized:
                release_login_reservation(client_ip, username, reservation)
            raise

    return render_template('login.html')


# Logout
@app.route('/logout', methods=['POST'])
def logout():
    if not is_valid_csrf():
        return "Invalid or missing CSRF token.", 403
    session.clear()
    return redirect('/')


# ---------------- DASHBOARD ---------------- #

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect('/login')
    return render_template('dashboard.html')


# Predictor Page
@app.route('/predict-page')
def predict_page():
    if 'user' not in session:
        return redirect('/login')
    return render_template('predict.html')


# ---------------- ML API ---------------- #

@app.route('/predict', methods=['POST'])
def predict():
    if 'user' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    if not is_valid_csrf():
        return jsonify({'error': 'Invalid or missing CSRF token.'}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Request body must be valid JSON.'}), 400

    if 'study' not in data or 'sleep' not in data:
        return jsonify({'error': 'Both study and sleep hours are required.'}), 400

    if isinstance(data['study'], bool) or isinstance(data['sleep'], bool):
        return jsonify({'error': 'Study and sleep hours must be valid numbers.'}), 400

    try:
        study = float(data['study'])
        sleep = float(data['sleep'])
    except (TypeError, ValueError, OverflowError):
        return jsonify({'error': 'Study and sleep hours must be valid numbers.'}), 400

    if not (math.isfinite(study) and math.isfinite(sleep)):
        return jsonify({'error': 'Study and sleep hours must be finite numbers.'}), 400

    if not (0.0 <= study <= 24.0) or not (0.0 <= sleep <= 24.0):
        return jsonify({'error': 'Study and sleep hours must be between 0 and 24.'}), 400

    features = pd.DataFrame([{'study_hours': study, 'sleep_hours': sleep}])
    result = model.predict(features)
    score = round(max(0.0, min(100.0, float(result[0]))), 2)

    # Save to DB
    with get_db() as conn:
        with conn:
            conn.execute(
                "INSERT INTO history (username, study, sleep, prediction) VALUES (?, ?, ?, ?)",
                (session['user'], study, sleep, score)
            )

    return jsonify({'prediction': score})


# ---------------- PROFILE ---------------- #

@app.route('/profile')
def profile():
    if 'user' not in session:
        return redirect('/login')

    with get_db() as conn:
        history = conn.execute(
            "SELECT * FROM history WHERE username=?",
            (session['user'],)
        ).fetchall()

    return render_template('profile.html',
                           user=session['user'],
                           history=history)


# ---------------- RUN ---------------- #

if __name__ == "__main__":
    debug_enabled = os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes")
    app.run(debug=debug_enabled)
