import os
from flask import Flask

app = Flask(__name__)

# قراءة الفلاج من الـ Environment
FLAG = os.environ.get("FLAG", "FLAG{default_flag}")

@app.route("/")
def index():
    return f"""
    <h1>Welcome to Shadow Login CTF</h1>
    <p>Can you find the hidden flag?</p>
    <!-- Maybe the flag is not here... -->
    """

@app.route("/flag")
def get_flag():
    return FLAG

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
