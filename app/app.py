import os, sqlite3, time, re
from flask import Flask, request, redirect, url_for, render_template_string, session, g, abort

FLAG = os.environ.get("FLAG", "FLAG{volcano_advanced_blind_sql}")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-in-prod")

DB_PATH = "app.db"

LOGIN_HTML = """
<!doctype html><title>Shadow Login</title>
<h2>Shadow Login</h2>
<form method="post">
  <input name="username" placeholder="username"><br>
  <input name="password" placeholder="password" type="password"><br>
  <button>Login</button>
</form>
<p>{{msg}}</p>
<hr>
<small>Tip: Admin dashboard available at /admin</small>
"""

ADMIN_HTML = """
<!doctype html><title>Admin</title>
<h2>Admin Dashboard</h2>
<p>User: {{user}}</p>
{% if is_admin %}
  <p><a href="/admin/flag">Get Flag</a></p>
{% else %}
  <p>You're not admin.</p>
{% endif %}
"""

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, check_same_thread=False)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    cur = db.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, is_admin INTEGER
    )""")
    cur.execute("DELETE FROM users")
    cur.executemany("INSERT INTO users(username,password,is_admin) VALUES(?,?,?)", [
        ("guest","guest",0),
        ("tester","test123",0),
        ("admin","super_strong_password_you_wont_guess",1),
    ])
    db.commit()

# Initialize DB at startup
with app.app_context():
    init_db()

# --- naive WAF ---
BAD_PATTERNS = [
    r"(--|/\*|\*/|;)",
    r"\bunion\b", r"\bselect\b", r"\binsert\b", r"\bupdate\b", r"\bdelete\b",
    r"\bsleep\b", r"\battach\b", r"\bpragma\b"
]
bad_re = re.compile("|".join(BAD_PATTERNS), flags=re.IGNORECASE)

def blocked(payload: str) -> bool:
    return bool(bad_re.search(payload or ""))

@app.route("/", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u = request.form.get("username","")
        p = request.form.get("password","")
        if blocked(u) or blocked(p):
            msg = "Blocked by filter!"
        else:
            q = f"SELECT id, username, is_admin FROM users WHERE username='{u}' AND password='{p}'"
            try:
                rows = get_db().execute(q).fetchall()
            except Exception:
                rows = []
                msg = "DB error"

            if rows:
                session["uid"] = rows[0]["id"]
                return redirect(url_for("admin"))
            else:
                msg = "Invalid. Try harder."
    return render_template_string(LOGIN_HTML, msg=msg)

@app.route("/probe")
def probe():
    cond = request.args.get("q","")
    time_based = request.args.get("t","0") == "1"

    if blocked(cond):
        return "BLOCK"

    q = f"SELECT 1 FROM users WHERE username='admin' AND ({cond}) LIMIT 1"
    try:
        row = get_db().execute(q).fetchone()
    except Exception:
        row = None

    if time_based and row:
        time.sleep(1.5)
    return "1" if row else "0"

@app.route("/admin")
def admin():
    uid = session.get("uid")
    if not uid:
        return redirect(url_for("login"))
    row = get_db().execute("SELECT username,is_admin FROM users WHERE id=?", (uid,)).fetchone()
    return render_template_string(ADMIN_HTML, user=row["username"], is_admin=bool(row["is_admin"]))

@app.route("/admin/flag")
def admin_flag():
    uid = session.get("uid")
    if not uid:
        return redirect(url_for("login"))
    row = get_db().execute("SELECT is_admin FROM users WHERE id=?", (uid,)).fetchone()
    if row and row["is_admin"] == 1:
        return FLAG
    abort(403)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
