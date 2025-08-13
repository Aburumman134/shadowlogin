import os, sqlite3, time, re, base64, secrets
from flask import Flask, request, redirect, url_for, render_template_string, session, g, jsonify, abort

FLAG = os.environ.get("FLAG", "FLAG{volcanoctf_9f4bA72Q}")  # غيّره من Variables بالمنصة
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-in-prod")

DB_PATH = "app.db"

LOGIN_HTML = """
<!doctype html>
<html><head><meta charset="utf-8"><title>Shadow Login</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto}
 input,button{padding:8px 10px;margin:6px 0}
 .ok{color:#2e7d32}.err{color:#c62828} pre{background:#111;color:#0f0;padding:10px;border-radius:8px;display:none}
 code{background:#111;color:#eee;padding:2px 6px;border-radius:6px}
</style>
</head><body>
<h1>Shadow Login</h1>
<form method="POST">
  <label>Username</label><br>
  <input name="username" required><br>
  <label>Password</label><br>
  <input name="password" type="password" required><br>
  <button>Login</button>
</form>

{% if msg %}<p class="{{cls}}">{{msg}}</p>{% endif %}

{% if status == "ok" %}
  <pre id="flagbox"></pre>
  <script>
    const NONCE="{{ nonce }}"; const EXP={{ exp }};
    async function getSecret(){
      if(Date.now()/1000>EXP){console.warn("nonce expired");return;}
      const r=await fetch("/api/flag",{method:"POST",
        headers:{"Content-Type":"application/json","X-Nonce":NONCE},
        body:JSON.stringify({t:Date.now()})});
      if(!r.ok){console.warn("blocked");return;}
      const j=await r.json(); const txt=atob(j.b64);
      const box=document.getElementById("flagbox"); box.style.display="block"; box.textContent=txt;
    }
    getSecret();
  </script>
{% endif %}

<hr>
<small>Tip: <code>/probe?q=&lt;boolean_condition&gt;</code> might help.</small>
</body></html>
"""

ADMIN_HTML = """
<!doctype html><meta charset="utf-8"><title>Admin</title>
<h2>Admin Dashboard</h2>
<p>User: {{user}} | is_admin={{is_admin}}</p>
<p>Secret is fetched client-side after successful login.</p>
"""

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, check_same_thread=False)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db(); c = db.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, is_admin INTEGER
    )""")
    c.execute("DELETE FROM users")
    c.executemany("INSERT INTO users(username,password,is_admin) VALUES(?,?,?)", [
        ("guest","guest",0),
        ("tester","test123",0),
        ("admin","super_strong_password_you_wont_guess",1),
    ])
    db.commit()

with app.app_context():
    init_db()

# فلتر بدائي (قابل للتجاوز) — لا يمنع length/substr
BAD = [
    r"(--|/\*|\*/|;)", r"\bunion\b", r"\bdrop\b", r"\binsert\b", r"\bupdate\b", r"\bdelete\b",
    r"\bpragma\b", r"\battach\b", r"\bsleep\b"
]
BAD_RE = re.compile("|".join(BAD), re.IGNORECASE)
def blocked(s): return bool(BAD_RE.search(s or ""))

@app.route("/", methods=["GET","POST"])
def login():
    msg = cls = None
    status = None; nonce=""; exp=0
    if request.method == "POST":
        u = request.form.get("username","")
        p = request.form.get("password","")
        if blocked(u) or blocked(p):
            msg, cls = "Blocked by filter!", "err"
        else:
            # ثغرة: حقن مباشر في WHERE
            q = f"SELECT id,username,is_admin FROM users WHERE username='{u}' AND password='{p}'"
            try:
                rows = get_db().execute(q).fetchall()
            except Exception:
                rows = []; msg,cls="DB error","err"
            if rows:
                session["uid"] = rows[0]["id"]
                # Nonce قصير العمر + جلب الفلاج عبر API فقط
                nonce = secrets.token_urlsafe(16); exp = int(time.time())+60
                session["nonce"]=nonce; session["nonce_exp"]=exp
                status="ok"; msg,cls="Login successful! A secret will be retrieved…","ok"
            else:
                msg,cls="Invalid. Try harder.","err"
    return render_template_string(LOGIN_HTML, msg=msg, cls=cls, status=status, nonce=nonce, exp=exp)

@app.route("/probe")
def probe():
    """
    قناة Blind لاختبار شروط على admin:
      /probe?q=length(password)>20
      /probe?q=substr(password,1,1)='s'
    True -> "1", False -> "0"
    """
    cond = request.args.get("q","")
    if blocked(cond): return "BLOCK"
    sql = f"SELECT 1 FROM users WHERE username='admin' AND ({cond}) LIMIT 1"
    try:
        row = get_db().execute(sql).fetchone()
    except Exception:
        row = None
    return "1" if row else "0"

@app.route("/admin")
def admin():
    uid = session.get("uid")
    if not uid: return redirect(url_for("login"))
    row = get_db().execute("SELECT username,is_admin FROM users WHERE id=?", (uid,)).fetchone()
    return render_template_string(ADMIN_HTML, user=row["username"], is_admin=bool(row["is_admin"]))

@app.route("/api/flag", methods=["POST"])
def api_flag():
    uid = session.get("uid")
    if not uid: abort(401)
    # تحقق من Nonce ووقته
    client_nonce = request.headers.get("X-Nonce","")
    if client_nonce != session.get("nonce","") or time.time() > session.get("nonce_exp",0):
        abort(403)
    # تأكد أن المستخدم Admin فعلاً
    row = get_db().execute("SELECT is_admin FROM users WHERE id=?", (uid,)).fetchone()
    if not row or row["is_admin"] != 1: abort(403)
    return jsonify({"b64": base64.b64encode(FLAG.encode()).decode()})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
