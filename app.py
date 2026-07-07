import os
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
    # HTTPS 环境下应设置为 True；开发环境（无 HTTPS）保持 False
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


@app.route("/")
def index():
    """首页：从 session 获取当前登录用户并展示信息（不含密码字段）"""
    username = session.get("username")
    user = USERS.get(username) if username else None
    # === 漏洞修复 #5：从展示数据中排除密码字段 ===
    display_user = {k: v for k, v in user.items() if k != "password"} if user else None
    return render_template("index.html", user=display_user)


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")  # === 漏洞修复 #6：频率限制，同一 IP 每分钟最多 5 次 ===
def login():
    """登录页：GET 返回登录表单，POST 验证用户名密码"""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = USERS.get(username)

        # === 漏洞修复 #1：使用 check_password_hash 比对哈希值 ===
        if user and check_password_hash(user["password"], password):
            # === 漏洞修复 #8：登录成功后重置 session + 标记为永久 ===
            session.clear()
            session["username"] = username
            session.permanent = True
            # === 漏洞修复 #10：PRG 模式 — 使用重定向而非直接渲染 ===
            return redirect(url_for("index"))
        else:
            # 此处使用模糊错误提示，不透露是用户名错误还是密码错误
            return render_template("login.html", error="用户名或密码错误，请重试")

    return render_template("login.html")


@app.route("/logout")
def logout():
    """登出：清除 session 后重定向到首页"""
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    # === 漏洞修复 #3：debug 模式由环境变量控制 ===
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=5000, debug=debug_mode)
