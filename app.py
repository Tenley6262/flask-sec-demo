import os
import sqlite3
from datetime import timedelta
from flask import Flask, render_template, request, redirect, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)

# === 漏洞修复 #2：强 Secret Key（从环境变量读取，本地开发回退使用硬编码） ===
app.secret_key = os.environ.get(
    "SECRET_KEY",
    "dev-key-2025"  # ⚠ 仅用于本地开发，生产环境务必通过环境变量 SECRET_KEY 设置一个强密钥
)

# === 漏洞修复 #7：CSRF 防护 ===
csrf = CSRFProtect(app)

# === 漏洞修复 #6：登录频率限制（每分钟最多 5 次请求） ===
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

# === 漏洞修复 #8：Session 安全配置（有效期 30 分钟 + HttpOnly + SameSite） ===
# === 漏洞修复 #9：HTTPS 环境安全 Cookie 配置 ===
app.config.update(
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get("ENABLE_HTTPS", "0") == "1",
)

# === 漏洞修复 #1：密码使用哈希存储（不再明文） ===
USERS = {
    "admin": {
        "username": "admin",
        "password": generate_password_hash("admin123"),
        "role": "admin",
        "email": "admin@example.com",
        "phone": "13800138000",
        "balance": 99999
    },
    "alice": {
        "username": "alice",
        "password": generate_password_hash("alice2025"),
        "role": "user",
        "email": "alice@example.com",
        "phone": "13900139001",
        "balance": 100
    }
}


def init_db():
    """初始化 SQLite 数据库，创建 users 表并插入默认用户"""
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect("data/users.db")
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            phone TEXT
        )
    """)
    # 插入默认用户（INSERT OR IGNORE 防止重复插入）
    c.execute("INSERT OR IGNORE INTO users (username, password, email, phone) VALUES ('admin', 'admin123', 'admin@example.com', '13800138000')")
    c.execute("INSERT OR IGNORE INTO users (username, password, email, phone) VALUES ('alice', 'alice2025', 'alice@example.com', '13900139001')")
    conn.commit()
    conn.close()
    print("[DB] 数据库初始化完成，默认用户已就绪")


@app.route("/")
def index():
    """首页：从 session 获取当前登录用户并展示信息（不含密码字段）"""
    username = session.get("username")
    user = USERS.get(username) if username else None
    display_user = {k: v for k, v in user.items() if k != "password"} if user else None
    return render_template("index.html", user=display_user, search_results=None, keyword="")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    """登录页：GET 返回登录表单，POST 验证用户名密码"""
    # 从查询参数获取注册成功提示
    msg = request.args.get("msg", "")

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = USERS.get(username)

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["username"] = username
            session.permanent = True
            return redirect(url_for("index"))
        else:
            return render_template("login.html", error="用户名或密码错误，请重试")

    return render_template("login.html", msg=msg)


@app.route("/register", methods=["GET", "POST"])
def register():
    """注册页：GET 显示表单，POST 将数据插入 SQLite（使用 f-string 拼接，存在 SQL 注入漏洞）"""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()

        conn = sqlite3.connect("data/users.db")
        c = conn.cursor()

        # === SQL 注入漏洞：使用 f-string 字符串拼接 SQL ===
        sql = f"INSERT INTO users (username, password, email, phone) VALUES ('{username}', '{password}', '{email}', '{phone}')"
        print(f"[SQL 注册] {sql}")

        try:
            c.execute(sql)
            conn.commit()
        except Exception as e:
            conn.close()
            return render_template("register.html", error=f"注册失败：{e}")

        conn.close()
        # 注册成功跳转到登录页并传递提示消息
        return redirect(url_for("login", msg="注册成功，请登录"))

    return render_template("register.html")


@app.route("/search")
def search():
    """搜索用户：通过 URL 参数 keyword 模糊匹配用户名或邮箱（使用 f-string 拼接，存在 SQL 注入漏洞）"""
    keyword = request.args.get("keyword", "").strip()
    search_results = []

    if keyword:
        conn = sqlite3.connect("data/users.db")
        c = conn.cursor()

        # === SQL 注入漏洞：使用 f-string 字符串拼接 SQL ===
        sql = f"SELECT id, username, email, phone FROM users WHERE username LIKE '%{keyword}%' OR email LIKE '%{keyword}%'"
        print(f"[SQL 搜索] {sql}")  # 打印 SQL 到控制台，方便观察注入效果

        try:
            c.execute(sql)
            search_results = c.fetchall()
        except Exception as e:
            print(f"[SQL 搜索错误] {e}")
            search_results = []
        conn.close()

    # 同时获取当前登录用户信息
    username = session.get("username")
    user = USERS.get(username) if username else None
    display_user = {k: v for k, v in user.items() if k != "password"} if user else None

    return render_template("index.html", user=display_user, search_results=search_results, keyword=keyword)


@app.route("/logout")
def logout():
    """登出：清除 session 后重定向到首页"""
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=5000, debug=debug_mode)
