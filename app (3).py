import urllib.request
import urllib.error
import urllib.parse
import socket
import ipaddress
import subprocess
import platform
import sqlite3
import os
import uuid
import re
import secrets
from datetime import timedelta
from flask import Flask, render_template, request, redirect, session, flash, url_for, abort, jsonify

app = Flask(__name__)
app.secret_key = "dev-key-2025"

# ===== Session 安全配置 =====
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# ===== SSRF 防护 =====
PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
]
ALLOWED_SCHEMES = {"http", "https"}


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def is_internal_ip(hostname):
    try:
        addr = socket.getaddrinfo(hostname, 80)[0][4][0]
        ip = ipaddress.ip_address(addr)
        for net in PRIVATE_NETWORKS:
            if ip in net:
                return True
        return False
    except Exception:
        return True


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
    fetch_status = session.pop("fetch_status", None)
    fetch_content = session.pop("fetch_content", None)
    fetch_url = session.pop("fetch_url", None)
    return render_template("index.html", user=user, results=results, keyword=keyword,
                           fetch_status=fetch_status, fetch_content=fetch_content, fetch_url=fetch_url)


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


@app.route("/fetch-url", methods=["POST"])
def fetch_url():
    if "username" not in session:
        return redirect("/login")
    url = request.form.get("url", "").strip()
    if not url:
        session["fetch_status"] = "错误"
        session["fetch_content"] = "URL 不能为空"
        session["fetch_url"] = ""
        return redirect("/")
    try:
        # 层1：URL 解析
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname

        # 层2：协议白名单
        if scheme not in ALLOWED_SCHEMES:
            session["fetch_status"] = "错误"
            session["fetch_content"] = f"不支持的协议：{scheme}，仅允许 http 和 https"
            session["fetch_url"] = url
            return redirect("/")

        # 层3：内网 IP 黑名单
        if is_internal_ip(hostname):
            session["fetch_status"] = "错误"
            session["fetch_content"] = f"禁止访问内网/保留地址：{hostname}"
            session["fetch_url"] = url
            return redirect("/")

        # 层4：关闭重定向跟随 + 设置超时
        opener = urllib.request.build_opener(NoRedirectHandler)
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        resp = opener.open(req, timeout=10)
        status = resp.status
        raw = resp.read()
        content_type = resp.headers.get("Content-Type", "")
        if "charset=" in content_type:
            encoding = content_type.split("charset=")[-1].split(";")[0].strip()
        else:
            encoding = "utf-8"
        try:
            body = raw.decode(encoding)
        except Exception:
            body = raw.decode("utf-8", errors="replace")
        if len(body) > 5000:
            body = body[:5000]
        session["fetch_status"] = status
        session["fetch_content"] = body
        session["fetch_url"] = url
    except urllib.error.HTTPError as e:
        session["fetch_status"] = e.code
        session["fetch_content"] = str(e)
        session["fetch_url"] = url
    except socket.gaierror:
        session["fetch_status"] = "错误"
        session["fetch_content"] = "域名解析失败，请检查 URL 是否正确"
        session["fetch_url"] = url
    except urllib.error.URLError as e:
        session["fetch_status"] = "错误"
        session["fetch_content"] = f"网络请求失败：{e.reason}"
        session["fetch_url"] = url
    except ValueError:
        session["fetch_status"] = "错误"
        session["fetch_content"] = "非法 URL 格式"
        session["fetch_url"] = url
    except Exception as e:
        session["fetch_status"] = "错误"
        session["fetch_content"] = f"请求出错：{str(e)}"
        session["fetch_url"] = url
    return redirect("/")


@app.route("/ping", methods=["GET", "POST"])
def ping():
    if "username" not in session:
        return redirect("/login")
    if request.method == "POST":
        ip = request.form.get("ip", "").strip()

        # 修复1：IP 白名单格式校验（仅允许标准 IPv4）
        ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
        if not re.match(ip_pattern, ip):
            return render_template("ping.html", output="错误：请输入合法的 IPv4 地址（如 8.8.8.8）", ip=ip)

        # 修复2：各段数值范围校验（0-255）
        parts = ip.split(".")
        if not all(0 <= int(p) <= 255 for p in parts):
            return render_template("ping.html", output="错误：IP 地址各段数值必须在 0~255 之间", ip=ip)

        # 修复3：构造安全命令（列表形式，shell=False）
        if platform.system().lower() == "windows":
            cmd = ["ping", "-n", "3", ip]
        else:
            cmd = ["ping", "-c", "3", ip]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                output = result.stdout
            else:
                output = result.stderr if result.stderr else "目标不可达或 Ping 失败"
        except subprocess.TimeoutExpired:
            output = "Ping 超时"
        except FileNotFoundError:
            output = "错误：系统未找到 ping 命令"
        except Exception:
            output = "执行 Ping 时发生未知错误"

        return render_template("ping.html", output=output, ip=ip)
    return render_template("ping.html")


@app.route("/xml-import", methods=["GET", "POST"])
def xml_import():
    if "username" not in session:
        return redirect("/login")
    if request.method == "POST":
        xml_data = request.form.get("xml_data", "").strip()

        # 修复1：XML 大小限制（100KB），防止 DoS
        if len(xml_data) > 100 * 1024:
            return render_template("xml_import.html", result='{"error": "XML 数据过大，请压缩后重试"}')

        # 修复2：拦截外部实体关键字，彻底阻断 XXE
        xxe_keywords = ["<!ENTITY", "<!DOCTYPE", "SYSTEM", "PUBLIC"]
        for kw in xxe_keywords:
            if kw in xml_data.upper():
                return render_template("xml_import.html", result='{"error": "禁止使用外部实体引用"}')

        # 修复3：前置 XML 格式校验
        if not xml_data.startswith("<") or not xml_data.endswith(">"):
            return render_template("xml_import.html", result='{"error": "无效的 XML 格式"}')

        # 修复4：安全解析 XML（无 DTD、无外部实体）
        try:
            import xml.etree.ElementTree as ET
            parser = ET.XMLParser()
            parser.entity.clear()
            root = ET.fromstring(xml_data, parser=parser)
            users = []
            for user_elem in root.findall(".//user"):
                name = user_elem.findtext("name", "")
                email = user_elem.findtext("email", "")
                users.append({"name": name, "email": email})
            if not users:
                result = json.dumps({"error": "未找到 user 节点"}, ensure_ascii=False, indent=2)
            else:
                result = json.dumps(users, ensure_ascii=False, indent=2)
        except ET.ParseError:
            result = json.dumps({"error": "XML 格式错误，请检查输入"}, ensure_ascii=False, indent=2)
        except Exception:
            result = json.dumps({"error": "XML 解析失败"}, ensure_ascii=False, indent=2)
        return render_template("xml_import.html", result=result)
    return render_template("xml_import.html")


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
