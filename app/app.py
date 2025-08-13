import os, base64, secrets, time
from flask import Flask, request, render_template_string, session, jsonify, abort

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-in-prod")

FLAG = os.environ.get("FLAG", "FLAG{not_set}")

# صفحة الدخول + منطق جلب الفلاج بعد النجاح عبر API محمية
LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Shadow Login</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 700px; margin: 40px auto; }
    input, button { padding: 8px 10px; margin: 6px 0; }
    .ok { color: #2e7d32; }
    .err { color: #c62828; }
    pre { background:#111;color:#0f0;padding:10px;border-radius:8px;display:none; }
  </style>
</head>
<body>
  <h1>Shadow Login</h1>
  <form method="POST">
    <label>Username</label><br>
    <input type="text" name="username" required><br>
    <label>Password</label><br>
    <input type="password" name="password" required><br>
    <button>Login</button>
  </form>

  {% if status == "ok" %}
    <p class="ok">Login successful! A secret will be retrieved…</p>
    <pre id="flagbox"></pre>
    <script>
      // Nonce ووقت انتهاء بسيط — يتم حقنه فقط بعد تسجيل الدخول
      const NONCE = "{{ nonce }}";
      const EXP = {{ exp }}; // unix time

      async function getSecret() {
        try {
          // تحقق وقتي بسيط على الفرونت (الحماية الحقيقية على السيرفر)
          if (Date.now()/1000 > EXP) { console.warn("nonce expired"); return; }
          const r = await fetch("/api/flag", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-Nonce": NONCE
            },
            body: JSON.stringify({ t: Date.now() })
          });
          if (!r.ok) { console.warn("request blocked"); return; }
          const data = await r.json();
          // السيرفر يرجّع Base64 — نفك الترميز هنا
          const txt = atob(data.b64);
          const box = document.getElementById("flagbox");
          box.style.display = "block";
          box.textContent = txt;
        } catch(e){ console.error(e); }
      }
      getSecret();
    </script>
  {% elif status == "err" %}
    <p class="err">Invalid username or password</p>
  {% endif %}

  <hr>
  <small>Tip: Admin dashboard? Not this time. Look closer.</small>
</body>
</html>
"""

@app.route("/", methods=["GET", "POST"])
def index():
    status = None
    nonce = ""
    exp = 0
    if request.method == "POST":
        u = request.form.get("username","")
        p = request.form.get("password","")

        # شرط نجاح بسيط (بدّله لاحقًا بثغرة/تحققك الخاص)
        if u == "admin" and p == "shadowpass":
            # فعِّل الجلسة للمستخدم وولّد Nonce قصير العمر
            session["auth"] = True
            nonce = secrets.token_urlsafe(16)
            exp = int(time.time()) + 60  # صالح لمدة 60 ثانية
            session["nonce"] = nonce
            session["nonce_exp"] = exp
            status = "ok"
        else:
            status = "err"

    return render_template_string(LOGIN_HTML, status=status, nonce=nonce, exp=exp)

@app.route("/api/flag", methods=["POST"])
def api_flag():
    # الحماية الأساسية: لازم جلسة صالحة + Nonce يطابق ومش منتهي
    if not session.get("auth"):
        abort(401)

    client_nonce = request.headers.get("X-Nonce", "")
    server_nonce = session.get("nonce", "")
    exp = session.get("nonce_exp", 0)

    if not client_nonce or client_nonce != server_nonce or time.time() > exp:
        abort(403)

    # رجّع الفلاج Base64 عشان ما يظهر نصيًا بالـ Network preview بسهولة
    b64 = base64.b64encode(FLAG.encode()).decode()
    return jsonify({"b64": b64})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
