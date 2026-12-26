from contextlib import closing
import os
import secrets
import sqlite3
import sys

from flask import Flask, render_template, request, redirect, session, jsonify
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

DB_PATH = os.environ.get("DATABASE_PATH", "users.db")

# Load ML model
model = train_model()


# ---------------- DATABASE SETUP ---------------- #
def get_db():
    return closing(sqlite3.connect(DB_PATH))


def init_db():
    with get_db() as conn:
        with conn:
            # Users table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT,
                    password TEXT
                )
            """)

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
        username = request.form['username']
        password = request.form['password']
        password_hash = generate_password_hash(password)

        with get_db() as conn:
            existing = conn.execute(
                "SELECT 1 FROM users WHERE username=?",
                (username,)
            ).fetchone()
            if existing:
                return render_template('signup.html'), 409

            with conn:
                conn.execute(
                    "INSERT INTO users VALUES (?, ?)",
                    (username, password_hash)
                )

        return redirect('/login')

    return render_template('signup.html')


# Login
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        with get_db() as conn:
            user = conn.execute(
                "SELECT password FROM users WHERE username=?",
                (username,)
            ).fetchone()

        if user and check_password_hash(user[0], password):
            session['user'] = username
            return redirect('/dashboard')

    return render_template('login.html')


# Logout
@app.route('/logout')
def logout():
    session.pop('user', None)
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

    data = request.get_json()

    study = float(data['study'])
    sleep = float(data['sleep'])

    result = model.predict([[study, sleep]])
    score = round(result[0], 2)

    # Save to DB
    with get_db() as conn:
        with conn:
            conn.execute(
                "INSERT INTO history VALUES (?, ?, ?, ?)",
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
