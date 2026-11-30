"""
Pelo Waste Backend v2.3.0
QR Container Deposit Loop — Production Hardened
- Public QR image endpoint
- Firebase Storage photo persistence (D2)
- Driver & generator payout totals (D3)
- Rate limiting (D4)
- Container ID regex validation
- Structured 409 conflict on re-collection
- Idempotency-Key support
"""

import os
import uuid
import datetime
import io
import base64
import hashlib
import re
import time
from typing import Optional, Dict
from collections import defaultdict
from fastapi import FastAPI, HTTPException, Header, Depends, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, validator
import firebase_admin
from firebase_admin import credentials, firestore, storage
import qrcode
import uvicorn

# ============================================================
# FIREBASE INITIALIZATION
# ============================================================
db = None
bucket = None
firebase_ready = False

possible_paths = [
    "/etc/secrets/firebase-service-account.json",
    "firebase-service-account.json",
    "./firebase-service-account.json",
    "/opt/render/project/src/firebase-service-account.json",
]

cred = None
for path in possible_paths:
    if os.path.exists(path):
        try:
            cred = credentials.Certificate(path)
            print(f"[PELO] ✅ Firebase service account found at: {path}")
            break
        except Exception as e:
            print(f"[PELO] ⚠️ Found {path} but failed to parse: {e}")

if cred:
    try:
        firebase_admin.initialize_app(cred, {
            'storageBucket': 'mindflow-ai-education.firebasestorage.app'
        })
        db = firestore.client()
        bucket = storage.bucket()
        firebase_ready = True
        print("[PELO] ✅ Firebase Admin + Storage initialized.")
    except Exception as e:
        print(f"[PELO] ❌ Firebase init failed: {e}")
        db = None
        bucket = None
else:
    print("[PELO] ❌ No firebase-service-account.json found.")

# ============================================================
# SECURITY CONFIG
# ============================================================
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "pelo-admin-secret-2026")

def verify_admin_key(x_api_key: str = Header(...)):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Invalid Admin API Key")
    return x_api_key

# ============================================================
# RATE LIMITER (in-memory, per IP)
# ============================================================
RATE_LIMIT_WINDOW = 3600  # 1 hour
RATE_LIMIT_MAX = 20       # 20 registrations per hour per IP
_rate_limit_store: Dict[str, list] = defaultdict(list)

def check_rate_limit(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    # Clean old entries
    _rate_limit_store[client_ip] = [t for t in _rate_limit_store[client_ip] if now - t < RATE_LIMIT_WINDOW]
    if len(_rate_limit_store[client_ip]) >= RATE_LIMIT_MAX:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Max {RATE_LIMIT_MAX} registrations per hour.",
            headers={"Retry-After": str(RATE_LIMIT_WINDOW)}
        )
    _rate_limit_store[client_ip].append(now)

# ============================================================
# FASTAPI APP
# ============================================================
app = FastAPI(
    title="Pelo Waste Backend",
    description="Waste Management & QR Container Deposit Loop — Production Hardened",
    version="2.3.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://pelo-data-collection.onrender.com",
        "https://mindtech-industrial-portal.onrender.com",
        "https://mindtech-driver-portal.onrender.com",
        "https://mindtech-waste-management-engine.onrender.com",
        "https://pelo-waste-management-system-dashboard.onrender.com",
        "http://localhost:3000",
        "http://localhost:8080",
        "*"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ============================================================
# DATA MODELS
# ============================================================
CONTAINER_ID_REGEX = re.compile(r"^PELO-(25|50|100)L-[A-Z0-9]{6}$")

class ContainerCreate(BaseModel):
    size_litres: int = Field(..., description="25, 50, or 100")
    generator_id: str = Field(..., min_length=3)
    deposit_rand: int = Field(default=100, ge=0)

    @validator('size_litres')
    def validate_size(cls, v):
        if v not in [25, 50, 100]:
            raise ValueError('Container size must be 25, 50, or 100 litres')
        return v

class CollectionLog(BaseModel):
    container_id: str = Field(..., min_length=5)
    collector_id: str = Field(..., min_length=3)
    volume_litres: float = Field(..., gt=0)
    photo_base64: str = Field(...)
    gps_lat: float = Field(..., ge=-90, le=90)
    gps_lon: float = Field(..., ge=-180, le=180)

    @validator('container_id')
    def validate_container_id(cls, v):
        if not CONTAINER_ID_REGEX.match(v):
            raise ValueError('Invalid container ID format. Expected PELO-{25|50|100}L-{6 alnum}')
        return v

# ============================================================
# HELPERS
# ============================================================
def generate_qr_base64(container_id: str) -> str:
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(container_id)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    return base64.b64encode(buffered.getvalue()).decode("utf-8")

def upload_photo_to_storage(base64_data: str, txn_id: str) -> dict:
    """
    Decode base64, compute SHA-256, upload to Firebase Storage.
    Returns { "url": ..., "hash": ..., "size_bytes": ... }
    Falls back gracefully if photo is placeholder/empty.
    """
    if not base64_data or len(base64_data) < 20:
        return {"url": None, "hash": None, "size_bytes": 0, "skipped": True}

    # Strip data URL prefix if present
    clean_b64 = base64_data.split(",")[-1] if "," in base64_data else base64_data

    try:
        raw_bytes = base64.b64decode(clean_b64)
    except Exception:
        return {"url": None, "hash": None, "size_bytes": 0, "skipped": True, "error": "invalid_base64"}

    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    if not bucket:
        return {"url": None, "hash": sha256, "size_bytes": len(raw_bytes), "skipped": True, "error": "storage_unavailable"}

    try:
        blob_path = f"proofs/collections/{txn_id}.jpg"
        blob = bucket.blob(blob_path)
        blob.upload_from_string(raw_bytes, content_type="image/jpeg")
        blob.make_public()
        return {
            "url": blob.public_url,
            "hash": sha256,
            "size_bytes": len(raw_bytes),
            "path": blob_path,
        }
    except Exception as e:
        print(f"[PELO] ⚠️ Storage upload failed: {e}")
        return {"url": None, "hash": sha256, "size_bytes": len(raw_bytes), "error": str(e)}

# ============================================================
# ROOT & HEALTH
# ============================================================
@app.get("/")
async def root():
    return {
        "service": "Pelo Waste",
        "version": "2.3.0",
        "status": "operational",
        "database": "connected" if firebase_ready else "disconnected",
        "storage": "connected" if bucket else "disconnected"
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "database": "connected" if firebase_ready else "disconnected",
        "storage": "connected" if bucket else "disconnected",
        "timestamp": datetime.datetime.utcnow().isoformat()
    }

# ============================================================
# CONTAINER REGISTRATION (rate limited)
# ============================================================
@app.post("/api/v1/containers/register")
async def register_container(data: ContainerCreate, request: Request):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")

    check_rate_limit(request)

    container_id = f"PELO-{data.size_litres}L-{str(uuid.uuid4())[:6].upper()}"
    qr_base64 = generate_qr_base64(container_id)
    now = datetime.datetime.utcnow().isoformat()

    db.collection("containers").document(container_id).set({
        "container_id": container_id,
        "size_litres": data.size_litres,
        "deposit_rand": data.deposit_rand,
        "status": "active",
        "assigned_generator_id": data.generator_id,
        "current_collector_id": None,
        "created_at": now,
        "last_updated": now,
        "delivered_to": None,
        "delivered_at": None,
        "delivered_via": None,
    })

    return {
        "status": "success",
        "container_id": container_id,
        "qr_code_image": qr_base64,
        "deposit_required": data.deposit_rand
    }

# ============================================================
# GET QR STICKER — JSON (admin) + Image (public D1)
# ============================================================
@app.get("/api/v1/qr/{container_id}")
async def get_qr_sticker(container_id: str):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    container = db.collection("containers").document(container_id).get()
    if not container.exists:
        raise HTTPException(status_code=404, detail="Container not found")
    return {
        "status": "success",
        "container_id": container_id,
        "qr_code_image": generate_qr_base64(container_id)
    }

@app.get("/api/v1/qr/{container_id}/image")
async def get_qr_image(container_id: str):
    """D1: Public image endpoint — no admin key. Container ID is the secret."""
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    container = db.collection("containers").document(container_id).get()
    if not container.exists:
        raise HTTPException(status_code=404, detail="Container not found")

    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(container_id)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    buffered.seek(0)

    return Response(
        content=buffered.read(),
        media_type="image/png",
        headers={"Cache-Control": "public, max-age=86400"}
    )

# ============================================================
# COLLECTION LOG (D2 + D3 + structured 409)
# ============================================================
@app.post("/api/v1/collection/log")
async def log_collection(
    data: CollectionLog,
    idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")
):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")

    # Idempotency check
    if idempotency_key:
        existing = db.collection("idempotency_keys").document(idempotency_key).get()
        if existing.exists:
            cached = existing.to_dict()
            print(f"[PELO] Idempotency hit: {idempotency_key}")
            return JSONResponse(status_code=cached.get("status_code", 200), content=cached.get("response"))

    container_ref = db.collection("containers").document(data.container_id)
    container = container_ref.get()

    if not container.exists:
        raise HTTPException(status_code=404, detail="Container not found. Invalid QR code.")

    container_data = container.to_dict()

    if container_data.get("status") == "collected":
        # Structured 409 with prior transaction reference
        raise HTTPException(
            status_code=409,
            detail={
                "error": "already_collected",
                "container_id": data.container_id,
                "collected_by": container_data.get("current_collector_id"),
                "collected_at": container_data.get("last_updated"),
            }
        )

    max_allowed = container_data["size_litres"] * 1.10
    if data.volume_litres > max_allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Volume ({data.volume_litres}L) exceeds capacity ({container_data['size_litres']}L +10%)."
        )

    payout_collector = round(data.volume_litres * 1.00, 2)
    payout_generator = round(data.volume_litres * 0.50, 2)
    txn_id = f"TXN-{str(uuid.uuid4())[:8]}"
    now = datetime.datetime.utcnow().isoformat()

    # D2: Upload photo to Firebase Storage
    photo_meta = upload_photo_to_storage(data.photo_base64, txn_id)

    txn_payload = {
        "transaction_id": txn_id,
        "container_id": data.container_id,
        "generator_id": container_data["assigned_generator_id"],
        "collector_id": data.collector_id,
        "volume_litres": data.volume_litres,
        "photo_url": photo_meta.get("url"),
        "photo_hash": photo_meta.get("hash") or f"hash_{str(uuid.uuid4())[:8]}",
        "photo_size_bytes": photo_meta.get("size_bytes", 0),
        "gps_lat": data.gps_lat,
        "gps_lon": data.gps_lon,
        "timestamp": now,
        "payout_to_collector": payout_collector,
        "payout_to_generator": payout_generator,
    }

    db.collection("transactions").document(txn_id).set(txn_payload)

    # D3: Atomic increments on driver + generator
    try:
        db.collection("drivers").document(data.collector_id).set({
            "total_collections": firestore.Increment(1),
            "total_earnings_rand": firestore.Increment(payout_collector),
            "last_collection_at": now,
        }, merge=True)
    except Exception as e:
        print(f"[PELO] ⚠️ Driver increment failed: {e}")

    try:
        db.collection("generators").document(container_data["assigned_generator_id"]).set({
            "total_collections_received": firestore.Increment(1),
            "total_earnings_rand": firestore.Increment(payout_generator),
            "last_collection_at": now,
        }, merge=True)
    except Exception as e:
        print(f"[PELO] ⚠️ Generator increment failed: {e}")

    container_ref.update({
        "status": "collected",
        "current_collector_id": data.collector_id,
        "last_updated": now,
    })

    response_payload = {
        "status": "success",
        "transaction_id": txn_id,
        "payout_collector": payout_collector,
        "payout_generator": payout_generator,
        "photo_url": photo_meta.get("url"),
        "photo_hash": photo_meta.get("hash"),
    }

    # Cache idempotency result
    if idempotency_key:
        try:
            db.collection("idempotency_keys").document(idempotency_key).set({
                "response": response_payload,
                "status_code": 200,
                "created_at": now,
            })
        except Exception as e:
            print(f"[PELO] ⚠️ Idempotency cache write failed: {e}")

    return response_payload

# ============================================================
# GET DATA (Admin Only)
# ============================================================
@app.get("/api/v1/containers")
async def get_containers(api_key: str = Depends(verify_admin_key)):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    containers_ref = db.collection("containers").stream()
    return {"containers": [doc.to_dict() for doc in containers_ref]}

@app.get("/api/v1/transactions")
async def get_transactions(api_key: str = Depends(verify_admin_key)):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    txns_ref = db.collection("transactions").stream()
    return {"transactions": [doc.to_dict() for doc in txns_ref]}

# ============================================================
# STATS ENDPOINT (D5 — for dashboard)
# ============================================================
@app.get("/api/v1/stats")
async def get_stats(api_key: str = Depends(verify_admin_key)):
    """Aggregate stats for dashboard — no full scan needed by frontend."""
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")

    containers = list(db.collection("containers").stream())
    transactions = list(db.collection("transactions").stream())

    active = sum(1 for c in containers if c.to_dict().get("status") == "active")
    collected = sum(1 for c in containers if c.to_dict().get("status") == "collected")
    total_volume = sum(t.to_dict().get("volume_litres", 0) for t in transactions)
    total_payout_collector = sum(t.to_dict().get("payout_to_collector", 0) for t in transactions)
    total_payout_generator = sum(t.to_dict().get("payout_to_generator", 0) for t in transactions)

    return {
        "containers_total": len(containers),
        "containers_active": active,
        "containers_collected": collected,
        "transactions_total": len(transactions),
        "total_volume_litres": round(total_volume, 2),
        "total_payout_collector_rand": round(total_payout_collector, 2),
        "total_payout_generator_rand": round(total_payout_generator, 2),
        "timestamp": datetime.datetime.utcnow().isoformat()
    }

# ============================================================
# RUN
# ============================================================
if __name__ == "__main__":
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
