import sqlite3
import json
import base64
from flask import Flask, request, redirect, render_template, make_response, g, url_for, abort

DB = "ctf_users.db"
APP_SECRET = "local_dev_secret_not_for_production"

app = Flask(__name__)
app.config['SECRET_KEY'] = APP_SECRET

# ----- DB helpers -----
def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB)
        db.row_factory = sqlite3.Row
    return db

def init_db():
    db = get_db()
    cur = db.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
    )
    """)
    # Add a normal user
    try:
        cur.execute("INSERT INTO users (username, password) VALUES (?,?)", ("alice","password123"))
    except sqlite3.IntegrityError:
        pass
    db.commit()

@app.teardown_appcontext
def close_db(error):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()

# ----- helpers for the "remember" cookie -----
def make_remember_token(username, is_admin=False):
    payload = {"username": username, "is_admin": bool(is_admin)}
    raw = json.dumps(payload).encode()
    token = base64.b64encode(raw).decode()
    return token

def parse_remember_token(token):
    try:
        raw = base64.b64decode(token)
        payload = json.loads(raw)
        # intentionally trusting the payload contents (vulnerability)
        return payload
    except Exception:
        return None

# ----- routes -----
@app.route("/")
def index():
    # check remember cookie
    remember = request.cookies.get("remember")
    user = None
    is_admin = False
    if remember:
        parsed = parse_remember_token(remember)
        if parsed and "username" in parsed:
            user = parsed.get("username")
            is_admin = bool(parsed.get("is_admin"))
    return render_template("index.html", user=user, is_admin=is_admin)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", error=None)
    username = request.form.get("username","").strip()
    password = request.form.get("password","")
    remember_me = request.form.get("remember","") == "on"

    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password))
    row = cur.fetchone()
    if row:
        resp = make_response(redirect(url_for("index")))
        if remember_me:
            # create token; NOTE: we store is_admin=False here for normal users.
            token = make_remember_token(username, is_admin=False)
            resp.set_cookie("remember", token, httponly=False)  # httponly=False intentionally
        return resp
    else:
        return render_template("login.html", error="Invalid username or password")

@app.route("/admin")
def admin():
    remember = request.cookies.get("remember")
    parsed = parse_remember_token(remember) if remember else None
    if not parsed:
        abort(403)
    # SERVER TRUSTS the is_admin field inside the remembered token (intentional vulnerability).
    if parsed.get("is_admin"):
        # flag is revealed only to admins
        try:
            with open("flag.txt", "r") as f:
                flag = f.read().strip()
        except FileNotFoundError:
            flag = "FLAG_FILE_MISSING"
        return render_template("admin.html", username=parsed.get("username"), flag=flag)
    else:
        abort(403)

@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie("remember")
    return resp

if __name__ == "__main__":
    with app.app_context():
        init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
