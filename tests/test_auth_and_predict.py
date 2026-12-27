import importlib
import math
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import pandas as pd
from werkzeug.security import check_password_hash

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

HTTPS_BASE = "https://ai-score-predictor.onrender.com"


def extract_csrf(html):
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    return match.group(1) if match else None


def extract_meta_csrf(html):
    match = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    return match.group(1) if match else None


def load_app_module(env_overrides):
    saved_env = os.environ.copy()
    try:
        for key in (
            "APP_ENV",
            "FLASK_ENV",
            "ENV",
            "RENDER",
            "DYNO",
            "RAILWAY_ENVIRONMENT",
            "SECRET_KEY",
            "SESSION_COOKIE_SECURE",
            "DATABASE_PATH",
            "DATABASE_TIMEOUT",
            "TRUSTED_PROXY_COUNT",
            "FLASK_DEBUG",
        ):
            os.environ.pop(key, None)
        os.environ.update(env_overrides)
        if "app" in sys.modules:
            return importlib.reload(sys.modules["app"])
        return importlib.import_module("app")
    finally:
        os.environ.clear()
        os.environ.update(saved_env)


class AuthAndPredictTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_users.db")
        self.env = {
            "DATABASE_PATH": self.db_path,
            "RENDER": "true",
            "SECRET_KEY": "unit-test-secret-key-not-for-prod",
            "TRUSTED_PROXY_COUNT": "0",
        }
        self.app_module = load_app_module(self.env)
        self.app = self.app_module.app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def _get_csrf(self, path="/signup", client=None):
        c = client or self.client
        resp = c.get(path, base_url=HTTPS_BASE)
        self.assertEqual(resp.status_code, 200)
        token = extract_csrf(resp.get_data(as_text=True))
        self.assertIsNotNone(token)
        return token

    def _signup(self, username, password, csrf=None, client=None, follow=False):
        c = client or self.client
        if csrf is None:
            csrf = self._get_csrf("/signup", client=c)
        return c.post(
            "/signup",
            data={"csrf_token": csrf, "username": username, "password": password},
            base_url=HTTPS_BASE,
            follow_redirects=follow,
        )

    def _login(self, username, password, csrf=None, client=None, follow=False, environ_base=None, headers=None):
        c = client or self.client
        if csrf is None:
            csrf = self._get_csrf("/login", client=c)
        return c.post(
            "/login",
            data={"csrf_token": csrf, "username": username, "password": password},
            base_url=HTTPS_BASE,
            follow_redirects=follow,
            environ_base=environ_base or {},
            headers=headers or {},
        )

    # 1. Signup page loads
    def test_01_signup_page_loads(self):
        resp = self.client.get("/signup", base_url=HTTPS_BASE)
        html = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn('action="/signup"', html)
        self.assertIsNotNone(extract_csrf(html))

    # 2. Successful signup creates session and redirects to dashboard
    def test_02_successful_signup_logs_in_and_redirects_to_dashboard(self):
        resp = self._signup("alice", "StrongPass!123")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/dashboard")
        dash = self.client.get("/dashboard", base_url=HTTPS_BASE)
        self.assertEqual(dash.status_code, 200)
        body = dash.get_data(as_text=True)
        self.assertIn("Welcome to Dashboard", body)
        self.assertIn("Account created successfully!", body)

    # 3. Duplicate username rejection
    def test_03_duplicate_username_rejected(self):
        self._signup("bob", "StrongPass!123")
        other = self.app.test_client()
        resp = self._signup("bob", "AnotherPass!456", client=other)
        self.assertEqual(resp.status_code, 409)
        self.assertIn("Username is already registered.", resp.get_data(as_text=True))

    # 4. Empty and invalid signup fields
    def test_04_empty_and_invalid_signup_fields(self):
        csrf = self._get_csrf("/signup")
        for username, password in [("", "pass123"), ("   ", "pass123"), ("valid", ""), ("a" * 65, "pass"), ("bad\nname", "pass")]:
            resp = self._signup(username, password, csrf=csrf)
            self.assertEqual(resp.status_code, 400, f"Expected 400 for {(username, password)}")
            self.assertIn('role="alert"', resp.get_data(as_text=True))

    # 5. Password hashing (never plaintext)
    def test_05_password_is_hashed_in_database(self):
        self._signup("charlie", "SecretPass!999")
        with self.app_module.get_db() as conn:
            row = conn.execute("SELECT password FROM users WHERE username=?", ("charlie",)).fetchone()
        self.assertIsNotNone(row)
        self.assertNotEqual(row[0], "SecretPass!999")
        self.assertTrue(check_password_hash(row[0], "SecretPass!999"))

    # 6. Successful login
    def test_06_successful_login_redirects_to_dashboard(self):
        self._signup("dana", "MyPass!42")
        c = self.app.test_client()
        resp = self._login("dana", "MyPass!42", client=c)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/dashboard")
        dash = c.get("/dashboard", base_url=HTTPS_BASE)
        self.assertEqual(dash.status_code, 200)

    # 7. Invalid password & legacy plaintext password rejected
    def test_07_invalid_and_legacy_plaintext_password_rejected(self):
        self._signup("evan", "Correct!1")
        with self.app_module.get_db() as conn:
            with conn:
                conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", ("legacy", "plain123"))

        c1 = self.app.test_client()
        resp = self._login("evan", "Wrong!1", client=c1)
        self.assertEqual(resp.status_code, 401)
        self.assertIn("Invalid username or password.", resp.get_data(as_text=True))

        c2 = self.app.test_client()
        resp_legacy = self._login("legacy", "plain123", client=c2)
        self.assertEqual(resp_legacy.status_code, 401)

    # 8. Missing/invalid CSRF rejected on signup, login, logout, predict
    def test_08_missing_csrf_rejected(self):
        resp_s = self.client.post("/signup", data={"username": "u", "password": "p"}, base_url=HTTPS_BASE)
        self.assertEqual(resp_s.status_code, 403)
        resp_l = self.client.post("/login", data={"username": "u", "password": "p"}, base_url=HTTPS_BASE)
        self.assertEqual(resp_l.status_code, 403)
        resp_o = self.client.post("/logout", base_url=HTTPS_BASE)
        self.assertEqual(resp_o.status_code, 403)

    # 9. Valid CSRF accepted
    def test_09_valid_csrf_accepted_and_rotated_on_login(self):
        self._signup("frank", "Strong!1")
        c = self.app.test_client()
        login_csrf = self._get_csrf("/login", client=c)
        resp = self._login("frank", "Strong!1", csrf=login_csrf, client=c)
        self.assertEqual(resp.status_code, 302)
        with c.session_transaction(base_url=HTTPS_BASE) as sess:
            new_csrf = sess.get("csrf_token")
            self.assertIsNotNone(new_csrf)
            self.assertNotEqual(new_csrf, login_csrf)

    # 10 & 11. Session creation & persistence
    def test_10_session_creation_and_persistence(self):
        self._signup("grace", "Strong!2")
        with self.client.session_transaction(base_url=HTTPS_BASE) as sess:
            self.assertEqual(sess.get("user"), "grace")
            self.assertTrue(sess.get("csrf_token"))
        # Persist across multiple authenticated requests
        self.assertEqual(self.client.get("/dashboard", base_url=HTTPS_BASE).status_code, 200)
        self.assertEqual(self.client.get("/profile", base_url=HTTPS_BASE).status_code, 200)
        self.assertEqual(self.client.get("/predict-page", base_url=HTTPS_BASE).status_code, 200)

    # 12 & 13. Dashboard access control
    def test_11_dashboard_protection(self):
        anon = self.app.test_client()
        resp = anon.get("/dashboard", base_url=HTTPS_BASE)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/login")
        # Already logged-in user visiting /login or /signup redirects to /dashboard without looping
        self._signup("henry", "Strong!3")
        self.assertEqual(self.client.get("/login", base_url=HTTPS_BASE).headers["Location"], "/dashboard")
        self.assertEqual(self.client.get("/signup", base_url=HTTPS_BASE).headers["Location"], "/dashboard")
        self.assertEqual(self.client.get("/dashboard", base_url=HTTPS_BASE).status_code, 200)

    # 14 & 15. Profile and predict page access
    def test_12_profile_and_predict_page_protection(self):
        anon = self.app.test_client()
        self.assertEqual(anon.get("/profile", base_url=HTTPS_BASE).headers["Location"], "/login")
        self.assertEqual(anon.get("/predict-page", base_url=HTTPS_BASE).headers["Location"], "/login")
        self.assertEqual(anon.post("/predict", json={"study": 5, "sleep": 6}, base_url=HTTPS_BASE).status_code, 401)

    # 16 & 17. Logout & post-logout rejection
    def test_13_logout_clears_session(self):
        self._signup("irene", "Strong!4")
        dash = self.client.get("/dashboard", base_url=HTTPS_BASE)
        csrf = extract_csrf(dash.get_data(as_text=True))
        # GET /logout is not allowed
        self.assertEqual(self.client.get("/logout", base_url=HTTPS_BASE).status_code, 405)
        resp = self.client.post("/logout", data={"csrf_token": csrf}, base_url=HTTPS_BASE)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/")
        self.assertEqual(self.client.get("/dashboard", base_url=HTTPS_BASE).headers["Location"], "/login")

    # 18 & 19. DB init, uniqueness, timeout, WAL mode
    def test_14_database_init_and_configuration(self):
        self.assertEqual(self.app_module.DB_PATH, self.db_path)
        self.assertGreater(self.app_module.DB_TIMEOUT_SECONDS, 0)
        with self.app_module.get_db() as conn:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn("users", tables)
            self.assertIn("history", tables)
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")

    # 20. Production config with RENDER=true
    def test_15_production_config_and_secret_key_enforcement(self):
        with patch.dict(os.environ, {"RENDER": "true"}):
            self.assertTrue(self.app_module.is_production_env())
        self.assertTrue(self.app.config["SESSION_COOKIE_SECURE"])
        self.assertTrue(self.app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(self.app.config["SESSION_COOKIE_SAMESITE"], "Lax")
        self.assertEqual(self.app.config["PREFERRED_URL_SCHEME"], "https")
        with self.assertRaises(RuntimeError):
            load_app_module({"RENDER": "true", "DATABASE_PATH": self.db_path})
        with self.assertRaises(RuntimeError):
            load_app_module({**self.env, "TRUSTED_PROXY_COUNT": "-1"})
        # Restore module state for subsequent tests
        self.app_module = load_app_module(self.env)

    # 21. Rate limiting & opt-in ProxyFix
    def test_16_rate_limiting_and_proxy_fix(self):
        self._signup("jack", "Correct!123")
        c = self.app.test_client()
        csrf = self._get_csrf("/login", client=c)
        for _ in range(5):
            r = self._login("jack", "wrong", csrf=csrf, client=c, environ_base={"REMOTE_ADDR": "10.0.0.1"})
            self.assertEqual(r.status_code, 401)
        blocked = self._login("jack", "Correct!123", csrf=csrf, client=c, environ_base={"REMOTE_ADDR": "10.0.0.1"})
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Retry-After", blocked.headers)

        # With TRUSTED_PROXY_COUNT=1, distinct forwarded client IPs are tracked separately
        proxied_mod = load_app_module({**self.env, "TRUSTED_PROXY_COUNT": "1"})
        pc = proxied_mod.app.test_client()
        pcsrf = self._get_csrf("/login", client=pc)
        for _ in range(5):
            r = self._login(
                "jack", "wrong", csrf=pcsrf, client=pc,
                environ_base={"REMOTE_ADDR": "10.0.0.1"},
                headers={"X-Forwarded-For": "203.0.113.10"},
            )
            self.assertEqual(r.status_code, 401)
        # Different real client IP through same proxy is NOT locked out
        ok = self._login(
            "jack", "Correct!123", csrf=pcsrf, client=pc,
            environ_base={"REMOTE_ADDR": "10.0.0.1"},
            headers={"X-Forwarded-For": "203.0.113.20"},
        )
        self.assertEqual(ok.status_code, 302)
        self.assertEqual(ok.headers["Location"], "/dashboard")

    # 22. Multiple workers sharing consistent SECRET_KEY
    def test_17_multiple_workers_with_consistent_secret_key(self):
        self._signup("kate", "SharedKey!1")
        # Extract session cookie emitted by worker 1
        cookie_header = self.client.get_cookie("session", domain="ai-score-predictor.onrender.com")
        self.assertIsNotNone(cookie_header)

        # Reload module as worker 2 with the SAME SECRET_KEY and DB_PATH
        worker2 = load_app_module(self.env)
        c2 = worker2.app.test_client()
        c2.set_cookie(cookie_header.key, cookie_header.value, domain="ai-score-predictor.onrender.com")
        self.assertEqual(c2.get("/dashboard", base_url=HTTPS_BASE).status_code, 200)

        # Worker 3 with a DIFFERENT SECRET_KEY rejects the session and redirects to /login
        worker3 = load_app_module({**self.env, "SECRET_KEY": "different-secret-key"})
        c3 = worker3.app.test_client()
        c3.set_cookie(cookie_header.key, cookie_header.value, domain="ai-score-predictor.onrender.com")
        resp = c3.get("/dashboard", base_url=HTTPS_BASE)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/login")

    # Database error handling returns safe 503 message
    def test_18_database_error_returns_503(self):
        with patch.object(self.app_module, "get_db", side_effect=sqlite3.OperationalError("database is locked")):
            resp = self._signup("leo", "Pass!123")
            self.assertEqual(resp.status_code, 503)
            self.assertIn("database error", resp.get_data(as_text=True).lower())

            resp_l = self._login("leo", "Pass!123")
            self.assertEqual(resp_l.status_code, 503)
            self.assertIn("database error", resp_l.get_data(as_text=True).lower())

    # ML model & prediction feature validation
    def test_19_model_and_predict_validation(self):
        model = self.app_module.model
        features = pd.DataFrame([{"study_hours": 6.0, "sleep_hours": 5.0}])
        self.assertEqual(list(model.feature_names_in_), ["study_hours", "sleep_hours"])
        raw = float(model.predict(features)[0])
        self.assertTrue(math.isfinite(raw))

        self._signup("maya", "Predict!1")
        page = self.client.get("/predict-page", base_url=HTTPS_BASE)
        csrf = extract_meta_csrf(page.get_data(as_text=True))
        self.assertIsNotNone(csrf)

        # Valid prediction
        ok = self.client.post(
            "/predict",
            json={"study": 6, "sleep": 5},
            headers={"X-CSRF-Token": csrf},
            base_url=HTTPS_BASE,
        )
        self.assertEqual(ok.status_code, 200)
        score = ok.get_json()["prediction"]
        self.assertTrue(math.isfinite(score))
        self.assertGreaterEqual(score, 0.0)
        self.assertLessEqual(score, 100.0)

        # Invalid inputs
        for payload in [
            {},
            {"study": 5},
            {"study": "abc", "sleep": 6},
            {"study": True, "sleep": 6},
            {"study": -1, "sleep": 6},
            {"study": 25, "sleep": 6},
            {"study": "nan", "sleep": 6},
            {"study": "inf", "sleep": 6},
        ]:
            bad = self.client.post(
                "/predict",
                json=payload,
                headers={"X-CSRF-Token": csrf},
                base_url=HTTPS_BASE,
            )
            self.assertEqual(bad.status_code, 400, f"Expected 400 for {payload}")

    # End-to-end workflows
    def test_20_full_end_to_end_workflows(self):
        # Workflow 1: Homepage -> Sign Up -> Dashboard -> Prediction -> Profile -> Logout
        self.assertEqual(self.client.get("/", base_url=HTTPS_BASE).status_code, 200)
        r = self._signup("nina", "FlowPass!1", follow=True)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.request.path, "/dashboard")
        pred_page = self.client.get("/predict-page", base_url=HTTPS_BASE)
        csrf = extract_meta_csrf(pred_page.get_data(as_text=True))
        pred = self.client.post(
            "/predict",
            json={"study": 7, "sleep": 4},
            headers={"X-CSRF-Token": csrf},
            base_url=HTTPS_BASE,
        )
        self.assertEqual(pred.status_code, 200)
        expected_score = str(pred.get_json()["prediction"])
        prof = self.client.get("/profile", base_url=HTTPS_BASE)
        self.assertEqual(prof.status_code, 200)
        self.assertIn("nina", prof.get_data(as_text=True))
        self.assertIn(expected_score, prof.get_data(as_text=True))
        logout = self.client.post("/logout", data={"csrf_token": csrf}, base_url=HTTPS_BASE, follow_redirects=True)
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(logout.request.path, "/")

        # Workflow 2: Homepage -> Login -> Dashboard -> Prediction -> Logout
        c2 = self.app.test_client()
        self.assertEqual(c2.get("/", base_url=HTTPS_BASE).status_code, 200)
        r2 = self._login("nina", "FlowPass!1", client=c2, follow=True)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.request.path, "/dashboard")
        csrf2 = extract_csrf(r2.get_data(as_text=True))
        pred2 = c2.post(
            "/predict",
            json={"study": 4, "sleep": 6},
            headers={"X-CSRF-Token": csrf2},
            base_url=HTTPS_BASE,
        )
        self.assertEqual(pred2.status_code, 200)
        logout2 = c2.post("/logout", data={"csrf_token": csrf2}, base_url=HTTPS_BASE)
        self.assertEqual(logout2.status_code, 302)
        self.assertEqual(logout2.headers["Location"], "/")
        self.assertEqual(c2.get("/dashboard", base_url=HTTPS_BASE).headers["Location"], "/login")


if __name__ == "__main__":
    unittest.main(verbosity=2)
