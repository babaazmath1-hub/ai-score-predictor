from flask import Flask, render_template, request, redirect, session, jsonify
import sqlite3
from model import train_model

app = Flask(__name__)
app.secret_key = "***REDACTED***"

# Load ML model
model = train_model()

# ---------------- DATABASE SETUP ---------------- #
def init_db():
    conn = sqlite3.connect("users.db")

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

    conn.close()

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

        conn = sqlite3.connect("users.db")
        conn.execute("INSERT INTO users VALUES (?, ?)", (username, password))
        conn.commit()
        conn.close()

        return redirect('/login')

    return render_template('signup.html')


# Login
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect("users.db")
        user = conn.execute(
            "SELECT * FROM users WHERE username=? AND password=?",
            (username, password)
        ).fetchone()
        conn.close()

        if user:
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
    conn = sqlite3.connect("users.db")
    conn.execute(
        "INSERT INTO history VALUES (?, ?, ?, ?)",
        (session['user'], study, sleep, score)
    )
    conn.commit()
    conn.close()

    return jsonify({'prediction': score})


# ---------------- PROFILE ---------------- #

@app.route('/profile')
def profile():
    if 'user' not in session:
        return redirect('/login')

    conn = sqlite3.connect("users.db")
    history = conn.execute(
        "SELECT * FROM history WHERE username=?",
        (session['user'],)
    ).fetchall()
    conn.close()

    return render_template('profile.html',
                           user=session['user'],
                           history=history)


# ---------------- RUN ---------------- #

if __name__ == "__main__":
    app.run(debug=True)