"""Secure Login System with attack prevention.

Setup:  pip install flask
Run:    python app.py      then open http://127.0.0.1:5001
"""
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing

from flask import Flask, abort, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

DATABASE = "users.db"
MAX_ATTEMPTS = 5          # wrong passwords allowed
LOCK_SECONDS = 5 * 60     # how long the lockout lasts

app = Flask(__name__)
app.config.update(
    SECRET_KEY=secrets.token_hex(32),   # signs the session cookie
    SESSION_COOKIE_HTTPONLY=True,       # JavaScript cannot read the cookie
    SESSION_COOKIE_SAMESITE="Lax",      # limits cross-site requests
    PERMANENT_SESSION_LIFETIME=15 * 60,
)
login_lock = threading.Lock()           # stops parallel guesses skipping the limit
DUMMY_HASH = generate_password_hash("not-a-real-password")

PAGE = """<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }}</title>
<style>
body { font-family: Segoe UI, sans-serif; background: #eef1f5; display: flex; justify-content: center; padding: 60px 16px; }
main { background: white; padding: 32px; border-radius: 12px; width: 320px; box-shadow: 0 4px 20px #0002; }
input, button { width: 100%; box-sizing: border-box; padding: 10px; margin: 6px 0; font-size: 15px; }
button { background: #1f2d3d; color: white; border: 0; border-radius: 6px; cursor: pointer; }
.message { color: #c0392b; }
</style>
<main>
<h2>{{ title }}</h2>
{% if message %}<p class="message">{{ message }}</p>{% endif %}
{% if user %}
  <p>Welcome, <b>{{ user }}</b>. You are logged in securely.</p>
  <form method="post" action="/logout">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <button>Log out</button>
  </form>
{% else %}
  <form method="post">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input name="username" placeholder="Username" required maxlength="20">
    <input name="password" type="password" placeholder="Password" required maxlength="128">
    <button>{{ title }}</button>
  </form>
  {% if title == "Log in" %}<a href="/register">Create an account</a>
  {% else %}<a href="/">Back to log in</a>{% endif %}
{% endif %}
</main>"""


def database():
    connection = sqlite3.connect(DATABASE)
    connection.execute("CREATE TABLE IF NOT EXISTS users "
                       "(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL)")
    connection.execute("CREATE TABLE IF NOT EXISTS attempts "
                       "(username TEXT PRIMARY KEY, failures INTEGER, locked_until REAL)")
    return connection


def show(title, message="", user=None, status=200):
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return render_template_string(PAGE, title=title, message=message,
                                  user=user, csrf=session["csrf"]), status


@app.before_request
def check_csrf():
    """Reject forms that did not come from our own pages."""
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(sent.encode(), expected.encode()):
            abort(400, "Form expired or invalid. Reload the page and try again.")


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'")
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=()"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return show("Register")
    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    if not re.fullmatch(r"[a-z0-9_]{3,20}", username):
        return show("Register", "Username: 3 to 20 letters, numbers or _", status=400)
    if not (8 <= len(password) <= 128 and re.search(r"[A-Za-z]", password)
            and re.search(r"\d", password)):
        return show("Register", "Password: at least 8 characters, with a letter and a number", status=400)
    try:
        with closing(database()) as db, db:
            # The ? placeholders prevent SQL injection
            db.execute("INSERT INTO users VALUES (?, ?)",
                       (username, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        return show("Register", "That username is taken", status=409)
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if "user" in session:
            return show("Dashboard", user=session["user"])
        return show("Log in")

    username = request.form.get("username", "").strip().lower()[:20]
    password = request.form.get("password", "")[:128]

    with login_lock, closing(database()) as db, db:
        row = db.execute("SELECT failures, locked_until FROM attempts WHERE username = ?",
                         (username,)).fetchone()
        failures, locked_until = row or (0, 0)
        now = time.time()

        if locked_until > now:
            wait = int(locked_until - now) + 1
            return show("Log in", f"Too many attempts. Try again in {wait} seconds.", status=429)
        if locked_until:        # an old lockout has ended, start counting again
            failures = 0

        user = db.execute("SELECT password_hash FROM users WHERE username = ?",
                          (username,)).fetchone()
        # Always check a hash, so unknown usernames take about the same time
        correct = check_password_hash(user[0] if user else DUMMY_HASH, password)

        if user and correct:
            db.execute("DELETE FROM attempts WHERE username = ?", (username,))
            session.clear()     # fresh session after login
            session.permanent = True
            session["user"] = username
            return redirect(url_for("login"))

        failures += 1
        locked_until = now + LOCK_SECONDS if failures >= MAX_ATTEMPTS else 0
        db.execute("INSERT OR REPLACE INTO attempts VALUES (?, ?, ?)",
                   (username, failures, locked_until))

    if locked_until:
        return show("Log in", "Too many attempts. Account locked for 5 minutes.", status=429)
    # Same message for a wrong username or password
    return show("Log in", f"Invalid username or password. {MAX_ATTEMPTS - failures} attempts left.", status=401)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)