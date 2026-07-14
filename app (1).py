import sqlite3
import os
import uuid
import re
import secrets
from datetime import timedelta
from flask import Flask, render_template, request, redirect, session, flash, url_for, abort

app = Flask(__name__)
app.secret_key = "dev-key-2025"

# ===== Session 安全配置 =====
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# ===== 上传白名单 =====
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "gif", "bmp", "webp"}
ALLOWED_MAGIC_BYTES = {
    b"\xff\xd8\xff": "jpg",
    b"\x89PNG\r\n\x1a\n": "png",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
    b"BM": "bmp",
    b"RIFF": "webp",
}
MAGIC_BYTE_LENGTH = max(len(k) for k in ALLOWED_MAGIC_BYTES)

# ===== CSRF 防护 =====
def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]

app.jinja_env.globals["csrf_token"] = generate_csrf_token

def validate_csrf():
    token = request.form.get("_csrf_token", "")
    stored = session.get("_csrf_token", "")
    if not token or not secrets.compare_digest(token, stored):
        abort(403, "CSRF 验证失败")

# ===== XSS 过滤辅助 =====
def strip_xss(text):
    if not text:
        return ""
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace('"', "&quot;").replace("'", "&#x27;")
    return text

# ===== 用户数据库 =====
USERS = {
    "admin": {
        "username": "admin",
        "password": "admin123",
        "role": "admin",
        "email": "admin@example.com",
        "phone": "13800138000",
        "balance": 99999
    },
    "alice": {
        "username": "alice",
        "password": "alice2025",
        "role": "user",
        "email": "alice@example.com",
        "phone": "13900139001",
        "balance": 100
    }
}


def init_db():
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect("data/users.db")
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            email TEXT,
            phone TEXT,
            balance REAL DEFAULT 0
        )
    """)
    try:
        c.execute("ALTER TABLE users ADD COLUMN balance REAL DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    c.execute("INSERT OR IGNORE INTO users (username, password, email, phone, balance) VALUES ('admin', 'admin123', 'admin@example.com', '13800138000', 99999)")
    c.execute("INSERT OR IGNORE INTO users (username, password, email, phone, balance) VALUES ('alice', 'alice2025', 'alice@example.com', '13900139001', 100)")
    conn.commit()
    conn.close()


init_db()


@app.route("/")
def index():
    username = session.get("username")
    user = USERS.get(username) if username else None
    results = session.pop("search_results", None)
    keyword = session.pop("search_keyword", None)
    return render_template("index.html", user=user, results=results, keyword=keyword)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        validate_csrf()
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username in USERS and USERS[username]["password"] == password:
            session["username"] = username
            session.permanent = True
            user = USERS[username]
            return render_template("index.html", user=user)
        else:
            return render_template("login.html", error="用户名或密码错误")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        validate_csrf()
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        email = request.form.get("email", "")
        phone = request.form.get("phone", "")
        conn = sqlite3.connect("data/users.db")
        c = conn.cursor()
        c.execute("INSERT INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)",
                   (username, password, email, phone))
        conn.commit()
        conn.close()
        flash("注册成功，请登录")
        return redirect("/login")
    return render_template("register.html")


@app.route("/search")
def search():
    keyword = request.args.get("keyword", "")
    conn = sqlite3.connect("data/users.db")
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT id, username, email, phone FROM users WHERE username LIKE ? OR email LIKE ?",
               (f"%{keyword}%", f"%{keyword}%"))
    rows = c.fetchall()
    conn.close()
    results = [dict(r) for r in rows]
    session["search_results"] = results
    session["search_keyword"] = keyword
    return redirect("/")


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if "username" not in session:
        return redirect("/login")
    if request.method == "POST":
        validate_csrf()
        f = request.files.get("file")
        if f is None or f.filename == "":
            return render_template("upload.html", error="请选择文件")

        original_filename = f.filename
        ext = original_filename.rsplit(".", 1)[-1].lower() if "." in original_filename else ""
        if ext not in ALLOWED_EXTENSIONS:
            return render_template("upload.html", error="仅允许上传图片文件（jpg/png/gif/bmp/webp）")

        file_head = f.read(MAGIC_BYTE_LENGTH)
        f.seek(0)
        matched = False
        for magic, magic_ext in ALLOWED_MAGIC_BYTES.items():
            if file_head.startswith(magic) and ext == magic_ext:
                matched = True
                break
        if not matched:
            return render_template("upload.html", error="文件内容与后缀名不匹配，请上传真实图片文件")

        upload_dir = os.path.join(app.root_path, "static", "uploads")
        os.makedirs(upload_dir, exist_ok=True)
        safe_filename = f"{uuid.uuid4().hex}.{ext}"
        save_path = os.path.join(upload_dir, safe_filename)
        f.save(save_path)

        file_url = url_for("static", filename=f"uploads/{safe_filename}")
        return render_template("upload.html", file_url=file_url, filename=safe_filename)
    return render_template("upload.html")


@app.route("/profile")
def profile():
    username = session.get("username")
    if not username:
        return redirect("/login")
    conn = sqlite3.connect("data/users.db")
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT id, username, email, phone, balance FROM users WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()
    if row:
        user = dict(row)
        return render_template("profile.html", user=user)
    return render_template("profile.html", error="用户不存在")


@app.route("/recharge", methods=["POST"])
def recharge():
    username = session.get("username")
    if not username:
        return redirect("/login")
    validate_csrf()
    amount = request.form.get("amount", "0")
    try:
        amount = float(amount)
    except ValueError:
        return "金额格式错误", 400
    if amount <= 0:
        return "充值金额必须大于0", 400
    conn = sqlite3.connect("data/users.db")
    c = conn.cursor()
    c.execute("UPDATE users SET balance = balance + ? WHERE username = ?", (amount, username))
    conn.commit()
    conn.close()
    return redirect("/profile")


@app.route("/change-password", methods=["POST"])
def change_password():
    if "username" not in session:
        return redirect("/login")
    validate_csrf()
    session_user = session.get("username", "")
    form_username = request.form.get("username", "")
    if form_username != session_user:
        return "无权修改他人的密码", 403
    old_password = request.form.get("old_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")
    if form_username not in USERS:
        return "用户不存在", 400
    if USERS[form_username]["password"] != old_password:
        return "原密码错误", 400
    if new_password != confirm_password:
        return "两次输入的新密码不一致", 400
    if len(new_password) < 6:
        return "新密码长度不能少于6位", 400
    USERS[form_username]["password"] = new_password
    conn = sqlite3.connect("data/users.db")
    c = conn.cursor()
    c.execute("UPDATE users SET password = ? WHERE username = ?", (new_password, form_username))
    conn.commit()
    conn.close()
    flash("密码修改成功")
    return redirect("/profile")


@app.route("/page")
def page():
    name = request.args.get("name", "")

    if "../" in name or "/" in name or "\\" in name:
        return render_template("index.html", page_content="非法页面名称")

    ALLOWED_PAGES = {"help"}
    if name not in ALLOWED_PAGES:
        return render_template("index.html", page_content="页面不存在")

    page_dir = os.path.join(app.root_path, "pages")
    page_dir_abs = os.path.abspath(page_dir)

    filepath = os.path.join(page_dir, name)
    filepath_abs = os.path.abspath(filepath)
    if filepath_abs.startswith(page_dir_abs):
        if os.path.isfile(filepath):
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
            return render_template("index.html", page_content=content)

    filepath_html = os.path.join(page_dir, name + ".html")
    filepath_html_abs = os.path.abspath(filepath_html)
    if filepath_html_abs.startswith(page_dir_abs):
        if os.path.isfile(filepath_html):
            with open(filepath_html, "r", encoding="utf-8") as f:
                content = f.read()
            return render_template("index.html", page_content=content)

    return render_template("index.html", page_content="页面不存在")


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
