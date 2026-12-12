import os, json, hmac, hashlib, sqlite3, secrets
from urllib.parse import parse_qsl
from pathlib import Path
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Header, UploadFile, File, Form
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from dotenv import load_dotenv

load_dotenv()
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
DB_PATH = os.getenv("DB_PATH", "legit_check.db")
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "uploads"))
UPLOAD_DIR.mkdir(exist_ok=True)
MAX_PHOTOS = 10
MAX_BYTES = 10 * 1024 * 1024
ALLOWED = {"image/jpeg", "image/png", "image/webp"}

app = FastAPI(title="LEGIT CHECK Mini App")

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.execute("""
        CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            username TEXT,
            category TEXT NOT NULL,
            brand TEXT NOT NULL,
            model TEXT NOT NULL,
            tariff TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'awaiting_payment',
            photos TEXT NOT NULL,
            expert_id INTEGER,
            verdict TEXT,
            explanation TEXT,
            created_at TEXT NOT NULL
        )""")
        c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY,
            username TEXT,
            first_name TEXT,
            created_at TEXT NOT NULL
        )""")

@app.on_event("startup")
def startup():
    init_db()

def verify_init_data(init_data: str):
    if not BOT_TOKEN:
        raise HTTPException(503, "Сервер ещё не настроен: отсутствует BOT_TOKEN")
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash", None)
        if not received_hash:
            raise ValueError("missing hash")
        data_check = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
        secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
        calculated = hmac.new(secret_key, data_check.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calculated, received_hash):
            raise ValueError("invalid signature")
        import time
        auth_date = int(pairs.get("auth_date", "0"))
        if time.time() - auth_date > 86400:
            raise ValueError("expired initData")
        user = json.loads(pairs["user"])
        return user
    except Exception:
        raise HTTPException(401, "Не удалось подтвердить пользователя Telegram")

def current_user(authorization: str | None):
    if not authorization or not authorization.startswith("tma "):
        raise HTTPException(401, "Откройте Mini App из Telegram")
    return verify_init_data(authorization[4:])

@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    with db() as c:
        c.execute("""INSERT INTO users(user_id, username, first_name, created_at)
        VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET
        username=excluded.username, first_name=excluded.first_name""",
        (user["id"], user.get("username"), user.get("first_name", ""),
         datetime.now(timezone.utc).isoformat()))
        count = c.execute("SELECT COUNT(*) n FROM requests WHERE user_id=?",
                          (user["id"],)).fetchone()["n"]
    return {"id": user["id"], "first_name": user.get("first_name", ""),
            "username": user.get("username"), "request_count": count}

@app.post("/api/requests")
async def create_request(
    authorization: str | None = Header(default=None),
    category: str = Form(...),
    brand: str = Form(...),
    model: str = Form(...),
    tariff: str = Form(...),
    photos: list[UploadFile] = File(...)
):
    user = current_user(authorization)
    if category not in {"Обувь", "Одежда", "Аксессуары", "Другое"}:
        raise HTTPException(400, "Неизвестная категория")
    if tariff not in {"standard", "premium"}:
        raise HTTPException(400, "Неизвестный тариф")
    brand, model = brand.strip(), model.strip()
    if not brand or not model or len(brand) > 80 or len(model) > 120:
        raise HTTPException(400, "Проверьте бренд и модель")
    if not photos or len(photos) > MAX_PHOTOS:
        raise HTTPException(400, f"Загрузите от 1 до {MAX_PHOTOS} фотографий")

    saved = []
    try:
        for photo in photos:
            if photo.content_type not in ALLOWED:
                raise HTTPException(400, "Разрешены JPG, PNG и WEBP")
            data = await photo.read()
            if len(data) > MAX_BYTES:
                raise HTTPException(400, "Размер одного фото — максимум 10 МБ")
            suffix = {"image/jpeg": ".jpg", "image/png": ".png",
                      "image/webp": ".webp"}[photo.content_type]
            name = secrets.token_hex(16) + suffix
            (UPLOAD_DIR / name).write_bytes(data)
            saved.append(name)
    except Exception:
        for name in saved:
            (UPLOAD_DIR / name).unlink(missing_ok=True)
        raise

    with db() as c:
        cur = c.execute("""
        INSERT INTO requests(user_id, username, category, brand, model,
        tariff, status, photos, created_at)
        VALUES(?,?,?,?,?,?,?,?,?)""",
        (user["id"], user.get("username"), category, brand, model, tariff,
         "awaiting_payment", json.dumps(saved),
         datetime.now(timezone.utc).isoformat()))
        request_id = cur.lastrowid
    # Payment is deliberately not marked as paid here. A verified provider
    # webhook must change status to "pending" before experts can process it.
    return {"id": request_id, "status": "awaiting_payment",
            "message": "Заявка создана. Следующий шаг — подтверждение оплаты."}

@app.get("/api/requests")
def list_requests(authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    with db() as c:
        rows = c.execute("""SELECT id, category, brand, model, tariff,
        status, verdict, explanation, created_at FROM requests
        WHERE user_id=? ORDER BY id DESC LIMIT 50""", (user["id"],)).fetchall()
    return [dict(row) for row in rows]

@app.get("/")
def index():
    return FileResponse("webapp/index.html")

app.mount("/static", StaticFiles(directory="webapp"), name="static")
