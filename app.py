import os, re, time, hmac, hashlib, secrets, sqlite3, smtplib, ssl, json, threading
from email.message import EmailMessage
import requests
from flask import Flask, request, jsonify, send_from_directory
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

app = Flask(__name__, static_folder="static")
SECRET = os.environ.get("SECRET_KEY") or secrets.token_hex(32)  # SECRET_KEY қойыңыз, әйтпесе қайта қосылғанда сессиялар жойылады
ser = URLSafeTimedSerializer(SECRET)
DB_PATH = os.environ.get("DB_PATH", "users.db")
DEMO = os.environ.get("DEMO_MODE") == "1"          # 1 болса код экранда көрінеді (тек тестке)
MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5")
lock = threading.Lock()
pending, hits = {}, {}


def db():
    c = sqlite3.connect(DB_PATH)
    c.execute("CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, salt TEXT, hash TEXT)")
    return c


def get_user(uid):
    with db() as c:
        return c.execute("SELECT id,salt,hash FROM users WHERE id=?", (uid,)).fetchone()


def err(msg, code=400):
    return jsonify(error=msg), code


def norm_id(ch, v):
    v = str(v or "").strip()
    if ch == "email":
        v = v.lower()
        return v if re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", v) and len(v) < 120 else None
    d = re.sub(r"\D", "", v)
    if len(d) == 11 and d[0] in "78":
        d = "7" + d[1:]
    return "+" + d if len(d) == 11 and d[0] == "7" else None


def hash_pw(pw, salt):
    return hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32).hex()


def code_mac(uid, code):
    return hmac.new(SECRET.encode(), f"{uid}:{code}".encode(), hashlib.sha256).hexdigest()


def allow(key, limit=10, window=3600):
    now = time.time()
    with lock:
        arr = [t for t in hits.get(key, []) if now - t < window]
        if len(arr) >= limit:
            hits[key] = arr
            return False
        arr.append(now)
        hits[key] = arr
        return True


def client_ip():
    return (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()


class NotConfigured(Exception):
    pass


def send_email(to, code):
    host, user, pw = os.environ.get("SMTP_HOST"), os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASS")
    if not (host and user and pw):
        raise NotConfigured("email")
    port = int(os.environ.get("SMTP_PORT", "465"))
    m = EmailMessage()
    m["Subject"] = "SmetaAI растау коды"
    m["From"] = os.environ.get("SMTP_FROM", user)
    m["To"] = to
    m.set_content(f"Сіздің SmetaAI растау кодыңыз: {code}\nКод 5 минут жарамды. Егер сіз сұрамасаңыз, бұл хатты елемеңіз.")
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=20) as s:
            s.login(user, pw)
            s.send_message(m)
    else:
        with smtplib.SMTP(host, port, timeout=20) as s:
            s.starttls(context=ssl.create_default_context())
            s.login(user, pw)
            s.send_message(m)


def send_sms(to, code):
    # Twilio. Басқа провайдерге ауыстыру үшін осы функцияны ғана өзгертіңіз.
    sid, tok = os.environ.get("TWILIO_SID"), os.environ.get("TWILIO_TOKEN")
    frm, svc = os.environ.get("TWILIO_FROM"), os.environ.get("TWILIO_MESSAGING_SERVICE")
    if not (sid and tok and (frm or svc)):
        raise NotConfigured("sms")
    data = {"To": to, "Body": f"SmetaAI коды: {code}. 5 минут жарамды."}
    data["MessagingServiceSid" if svc else "From"] = svc or frm
    r = requests.post(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json", data=data, auth=(sid, tok), timeout=20)
    if r.status_code >= 300:
        raise RuntimeError(r.text[:300])


def token_for(uid):
    return ser.dumps({"id": uid})


def auth_id():
    h = request.headers.get("Authorization", "")
    if not h.startswith("Bearer "):
        return None
    try:
        return ser.loads(h[7:], max_age=7 * 86400)["id"]
    except (BadSignature, SignatureExpired, KeyError):
        return None


@app.get("/")
def index():
    return send_from_directory("static", "index.html")


@app.post("/api/send-code")
def send_code():
    d = request.get_json(silent=True) or {}
    mode, ch = d.get("mode"), d.get("channel")
    if mode not in ("login", "reg") or ch not in ("email", "phone"):
        return err("Дұрыс емес сұрау")
    uid = norm_id(ch, d.get("id"))
    if not uid:
        return err("Email немесе телефон дұрыс емес")
    if not allow("ip:" + client_ip()):
        return err("Тым көп сұрау. Кейінірек қайталаңыз", 429)
    p = pending.get(uid)
    if p and time.time() - p["sent"] < 30:
        return err("Қайта жіберу үшін 30 секунд күтіңіз", 429)
    row = get_user(uid)
    if mode == "reg" and row:
        return err("Бұл аккаунт бұрын тіркелген. «Кіру» бөліміне өтіңіз", 409)
    if mode == "login" and not row:
        return err("Бұл аккаунт тіркелмеген", 404)
    rec = {"mode": mode, "sent": time.time(), "exp": time.time() + 300, "tries": 0}
    if ch == "email" and mode == "reg":
        pw = d.get("password")
        if not isinstance(pw, str) or not 6 <= len(pw) <= 128:
            return err("Құпиясөз 6–128 таңба болсын")
        rec["salt"] = secrets.token_hex(16)
        rec["hash"] = hash_pw(pw, rec["salt"])
    code = str(secrets.randbelow(900000) + 100000)
    rec["code"] = code_mac(uid, code)
    out = {"ok": True}
    if DEMO:
        out["demo_code"] = code
    else:
        try:
            (send_email if ch == "email" else send_sms)(uid, code)
        except NotConfigured:
            return err("Код жіберу қызметі әлі бапталмаған (README қараңыз)", 503)
        except Exception as e:
            app.logger.error("send failed: %s", e)
            return err("Кодты жіберу сәтсіз болды. Кейінірек қайталаңыз", 502)
    pending[uid] = rec
    return jsonify(out)


@app.post("/api/verify")
def verify():
    d = request.get_json(silent=True) or {}
    raw = str(d.get("id") or "")
    uid = norm_id("email" if "@" in raw else "phone", raw)
    p = pending.get(uid) if uid else None
    if not p:
        return err("Алдымен код сұраңыз")
    if time.time() > p["exp"]:
        pending.pop(uid, None)
        return err("Код мерзімі өтті. Жаңа код алыңыз")
    p["tries"] += 1
    if p["tries"] > 5:
        pending.pop(uid, None)
        return err("Тым көп әрекет. Жаңа код алыңыз", 429)
    if not hmac.compare_digest(p["code"], code_mac(uid, str(d.get("code") or "").strip())):
        return err(f"Код қате. Қалған әрекет: {5 - p['tries']}")
    if p["mode"] == "reg":
        try:
            with db() as c:
                c.execute("INSERT INTO users(id,salt,hash) VALUES(?,?,?)", (uid, p.get("salt"), p.get("hash")))
        except sqlite3.IntegrityError:
            return err("Бұл аккаунт тіркелген", 409)
    pending.pop(uid, None)
    return jsonify(token=token_for(uid), id=uid)


@app.post("/api/login")
def login():
    d = request.get_json(silent=True) or {}
    uid = norm_id("email", d.get("email"))
    pw = d.get("password")
    if not allow("login:" + client_ip(), 20):
        return err("Тым көп әрекет. Кейінірек қайталаңыз", 429)
    row = get_user(uid) if uid else None
    if not row or not row[2] or not isinstance(pw, str) or not hmac.compare_digest(hash_pw(pw, row[1]), row[2]):
        return err("Пошта немесе құпиясөз қате", 401)
    return jsonify(token=token_for(uid), id=uid)


@app.post("/api/ai")
def ai():
    uid = auth_id()
    if not uid:
        return err("Алдымен аккаунтқа кіріңіз", 401)
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return err("ЖИ кілті бапталмаған (ANTHROPIC_API_KEY)", 503)
    if not allow("ai:" + uid, 30):
        return err("Сағатына 30 сұрау шегі толды", 429)
    prompt = str((request.get_json(silent=True) or {}).get("prompt") or "")[:20000]
    if not prompt:
        return err("Бос сұрау")
    try:
        r = requests.post("https://api.anthropic.com/v1/messages",
                          headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
                          json={"model": MODEL, "max_tokens": 3000, "messages": [{"role": "user", "content": prompt}]}, timeout=90)
        r.raise_for_status()
        text = "".join(b.get("text", "") for b in r.json().get("content", []))
        m = re.search(r"[\[{].*[\]}]", text, re.S)
        return jsonify(data=json.loads(m.group(0)))
    except Exception as e:
        app.logger.error("ai failed: %s", e)
        return err("ЖИ жауап бере алмады. Қайталап көріңіз", 502)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
