"""
Pelo Waste Backend v2.3.3
Waste Management, QR Container Deposit Loop & Zero-Trust Attestation API
- Added pelo-poc.onrender.com to CORS origins
- Public /health, /api/v1/verify/chsh, /api/v1/apps/pelo/status & /api/v1/verify/certificate/{hash}
- Secured X-API-Key write endpoints (/api/v1/containers/register, /api/v1/collection/log)
- Atomic Firestore transactions for collection logging & payouts
- Idempotency-Key deduplication + per-IP rate limiting
"""

import os
import hmac
import uuid
import datetime
import io
import base64
import hashlib
import json
import re
import time
from typing import Optional, Dict, List
from collections import defaultdict

from fastapi import FastAPI, HTTPException, Header, Depends, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
import firebase_admin
from firebase_admin import credentials, firestore, storage
import qrcode
import uvicorn

# ============================================================
# CONFIGURATION & FIREBASE INITIALIZATION
# ============================================================
APP_VERSION = "2.3.3"
SA_PATENT_REF = "SA 2026/05142"
CANONICAL_ANCHOR = {
    "chsh_s": 2.76,
    "ibm_job_id": "d8uhvl4bp3hs738628cg",
    "hardware": "ibm_kingston",
    "date": "2026-08",
}
REPLICATION_ANCHOR = {
    "chsh_s": 2.02,
    "ibm_job_id": "on_demand_fez_01",
    "hardware": "ibm_fez",
    "date": "2026-11",
}

MAX_PHOTO_BYTES = 5 * 1024 * 1024  # 5 MB decoded limit
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "").strip()
if not ADMIN_API_KEY:
    ADMIN_API_KEY = "pelo-admin-secret-2026"
    print("[PELO] ⚠️ ADMIN_API_KEY env var not set; using fallback key. Set ADMIN_API_KEY in Render.")

default_origins = [
    "https://pelo-verify-portal.onrender.com",
    "https://pelo-data-collection.onrender.com",
    "https://pelo-waste-management-system-dashboard.onrender.com",
    "https://mindtech-waste-management-engine.onrender.com",
    "https://mindtech-driver-portal.onrender.com",
    "https://mindtech-industrial-portal.onrender.com",
    "https://pelo-complete.onrender.com",
    "https://pelo-poc.onrender.com",                    # ← ADDED v2.3.3
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:8000",
]
env_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
ALLOWED_ORIGINS: List[str] = env_origins if env_origins else default_origins

db = None
bucket = None
firebase_ready = False

possible_paths = [
    "/etc/secrets/firebase-service-account.json",
    "firebase-service-account.json",
    "./firebase-service-account.json",
    "/opt/render/project/src/firebase-service-account.json",
]

for path in possible_paths:
    if os.path.exists(path):
        try:
            cred = credentials.Certificate(path)
            firebase_admin.initialize_app(
                cred,
                {"storageBucket": os.getenv("FIREBASE_STORAGE_BUCKET", "mindflow-ai-education.firebasestorage.app")},
            )
            db = firestore.client()
            bucket = storage.bucket()
            firebase_ready = True
            print(f"[PELO] ✅ Firebase Admin + Storage initialized from {path}")
            break
        except Exception as e:
            print(f"[PELO] ⚠️ Failed initializing Firebase from {path}: {e}")

if not firebase_ready:
    print("[PELO] ❌ Firebase not initialized; endpoints requiring Firestore will return 503.")

# ============================================================
# SECURITY & RATE LIMITER
# ============================================================
def verify_admin_key(x_api_key: Optional[str] = Header(None, alias="X-API-Key")) -> str:
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing X-API-Key header")
    if not hmac.compare_digest(x_api_key.encode("utf-8"), ADMIN_API_KEY.encode("utf-8")):
        raise HTTPException(status_code=403, detail="Invalid Admin API Key")
    return x_api_key

RATE_LIMIT_WINDOW = int(os.getenv("RATE_LIMIT_WINDOW_SEC", "3600"))
RATE_LIMIT_MAX = int(os.getenv("RATE_LIMIT_MAX_PER_HOUR", "60"))
_rate_limit_store: Dict[str, List[float]] = defaultdict(list)

def check_rate_limit(request: Request):
    forwarded = request.headers.get("X-Forwarded-For", "")
    client_ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "unknown")
    now = time.time()
    timestamps = [t for t in _rate_limit_store[client_ip] if now - t < RATE_LIMIT_WINDOW]
    if len(timestamps) >= RATE_LIMIT_MAX:
        _rate_limit_store[client_ip] = timestamps
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Max {RATE_LIMIT_MAX} write requests per hour.",
            headers={"Retry-After": str(RATE_LIMIT_WINDOW)},
        )
    timestamps.append(now)
    _rate_limit_store[client_ip] = timestamps

# ============================================================
# FASTAPI APP
# ============================================================
app = FastAPI(
    title="Pelo Waste Backend",
    description="Pelo Waste Management Ecosystem — QR Container Deposit Loop & Zero-Trust Verification",
    version=APP_VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key", "Idempotency-Key", "Accept"],
)

# ============================================================
# MODELS & VALIDATORS
# ============================================================
CONTAINER_ID_REGEX = re.compile(r"^PELO-(25|50|100)L-[A-Z0-9]{6}$")
SHA256_HEX_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")

class ContainerCreate(BaseModel):
    size_litres: int = Field(..., description="25, 50, or 100")
    generator_id: str = Field(..., min_length=2, max_length=120)
    deposit_rand: int = Field(default=100, ge=0, le=100000)

    @field_validator("size_litres")
    @classmethod
    def validate_size(cls, v: int) -> int:
        if v not in (25, 50, 100):
            raise ValueError("Container size must be 25, 50, or 100 litres")
        return v

class CollectionLog(BaseModel):
    container_id: str = Field(..., min_length=5, max_length=32)
    collector_id: str = Field(..., min_length=2, max_length=120)
    volume_litres: float = Field(..., gt=0, le=10000)
    photo_base64: str = Field(default="")
    gps_lat: float = Field(..., ge=-90, le=90)
    gps_lon: float = Field(..., ge=-180, le=180)

    @field_validator("container_id")
    @classmethod
    def validate_container_id(cls, v: str) -> str:
        normalized = v.strip().upper()
        if not CONTAINER_ID_REGEX.match(normalized):
            raise ValueError("Invalid container ID format. Expected PELO-{25|50|100}L-{6 alnum}")
        return normalized

# ============================================================
# HELPERS
# ============================================================
def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def generate_qr_base64(container_id: str) -> str:
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(container_id)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    return base64.b64encode(buffered.getvalue()).decode("utf-8")

def upload_photo_to_storage(base64_data: str, txn_id: str) -> dict:
    if not base64_data or len(base64_data.strip()) < 24:
        return {"url": None, "hash": None, "size_bytes": 0, "skipped": True}
    clean_b64 = base64_data.split(",")[-1].strip()
    try:
        raw_bytes = base64.b64decode(clean_b64, validate=True)
    except Exception:
        return {"url": None, "hash": None, "size_bytes": 0, "skipped": True, "error": "invalid_base64"}

    if len(raw_bytes) > MAX_PHOTO_BYTES:
        raise HTTPException(status_code=413, detail="Photo payload exceeds 5 MB limit")

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if not bucket:
        return {"url": None, "hash": sha256, "size_bytes": len(raw_bytes), "skipped": True, "error": "storage_unavailable"}

    try:
        blob_path = f"proofs/collections/{txn_id}.jpg"
        blob = bucket.blob(blob_path)
        blob.upload_from_string(raw_bytes, content_type="image/jpeg")
        blob.make_public()
        return {"url": blob.public_url, "hash": sha256, "size_bytes": len(raw_bytes), "path": blob_path}
    except Exception as e:
        print(f"[PELO] ⚠️ Storage upload failed: {e}")
        return {"url": None, "hash": sha256, "size_bytes": len(raw_bytes), "error": str(e)}

def compute_certificate_hash(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def write_audit_log(action: str, actor: str, target_id: str, details: dict):
    if not db:
        return
    try:
        db.collection("audit_logs").add({
            "action": action,
            "actor": actor,
            "target_id": target_id,
            "details": details,
            "timestamp": utc_now_iso(),
        })
    except Exception as e:
        print(f"[PELO] ⚠️ Audit log write failed: {e}")

# ============================================================
# ROOT, HEALTH & ECOSYSTEM TELEMETRY
# ============================================================
@app.get("/")
async def root():
    return {
        "service": "Pelo Waste Backend",
        "ecosystem": "Pelo Waste Management Ecosystem",
        "version": APP_VERSION,
        "patent": SA_PATENT_REF,
        "status": "operational",
        "database": "connected" if firebase_ready else "disconnected",
        "storage": "connected" if bucket else "disconnected",
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "version": APP_VERSION,
        "database": "connected" if firebase_ready else "disconnected",
        "storage": "connected" if bucket else "disconnected",
        "timestamp": utc_now_iso(),
    }

@app.get("/api/v1/verify/chsh")
async def verify_chsh():
    return {
        "status": "verified",
        "patent": SA_PATENT_REF,
        "chsh_s": CANONICAL_ANCHOR["chsh_s"],
        "s_value": CANONICAL_ANCHOR["chsh_s"],
        "canonical_proof": CANONICAL_ANCHOR,
        "on_demand_replication": REPLICATION_ANCHOR,
        "timestamp": utc_now_iso(),
    }

@app.get("/api/v1/apps/pelo/status")
async def pelo_app_status():
    return {
        "app": "pelo",
        "ecosystem": "Pelo Waste Management Ecosystem",
        "version": APP_VERSION,
        "status": "operational",
        "database_connected": firebase_ready,
        "storage_connected": bucket is not None,
        "patent": SA_PATENT_REF,
        "timestamp": utc_now_iso(),
    }

# ============================================================
# CONTAINER REGISTRATION & QR ENDPOINTS
# ============================================================
@app.post("/api/v1/containers/register")
async def register_container(
    data: ContainerCreate,
    request: Request,
    idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key"),
    api_key: str = Depends(verify_admin_key),
):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")

    check_rate_limit(request)

    if idempotency_key:
        cached_doc = db.collection("idempotency_keys").document(idempotency_key).get()
        if cached_doc.exists:
            cached = cached_doc.to_dict()
            return JSONResponse(status_code=cached.get("status_code", 200), content=cached.get("response"))

    container_id = f"PELO-{data.size_litres}L-{uuid.uuid4().hex[:6].upper()}"
    qr_base64 = generate_qr_base64(container_id)
    now = utc_now_iso()

    db.collection("containers").document(container_id).set({
        "container_id": container_id,
        "size_litres": data.size_litres,
        "deposit_rand": data.deposit_rand,
        "status": "active",
        "assigned_generator_id": data.generator_id.strip(),
        "current_collector_id": None,
        "created_at": now,
        "last_updated": now,
        "delivered_to": None,
        "delivered_at": None,
        "delivered_via": None,
    })

    response_payload = {
        "status": "success",
        "container_id": container_id,
        "qr_code_image": qr_base64,
        "deposit_required": data.deposit_rand,
    }

    if idempotency_key:
        try:
            db.collection("idempotency_keys").document(idempotency_key).set({
                "response": response_payload,
                "status_code": 200,
                "created_at": now,
            })
        except Exception as e:
            print(f"[PELO] ⚠️ Idempotency cache write failed: {e}")

    write_audit_log("container_registered", data.generator_id.strip(), container_id, {"size_litres": data.size_litres})
    return response_payload

@app.get("/api/v1/qr/{container_id}")
async def get_qr_sticker(container_id: str):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    normalized = container_id.strip().upper()
    container = db.collection("containers").document(normalized).get()
    if not container.exists:
        raise HTTPException(status_code=404, detail="Container not found")
    return {
        "status": "success",
        "container_id": normalized,
        "qr_code_image": generate_qr_base64(normalized),
    }

@app.get("/api/v1/qr/{container_id}/image")
async def get_qr_image(container_id: str):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    normalized = container_id.strip().upper()
    container = db.collection("containers").document(normalized).get()
    if not container.exists:
        raise HTTPException(status_code=404, detail="Container not found")
    img_b64 = generate_qr_base64(normalized)
    return Response(
        content=base64.b64decode(img_b64),
        media_type="image/png",
        headers={"Cache-Control": "public, max-age=86400"},
    )

# ============================================================
# COLLECTION LOG (ATOMIC TRANSACTION + CERTIFICATE ISSUANCE)
# ============================================================
@app.post("/api/v1/collection/log")
async def log_collection(
    data: CollectionLog,
    request: Request,
    idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key"),
    api_key: str = Depends(verify_admin_key),
):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")

    check_rate_limit(request)

    if idempotency_key:
        existing = db.collection("idempotency_keys").document(idempotency_key).get()
        if existing.exists:
            cached = existing.to_dict()
            return JSONResponse(status_code=cached.get("status_code", 200), content=cached.get("response"))

    container_ref = db.collection("containers").document(data.container_id)
    container_snap = container_ref.get()
    if not container_snap.exists:
        raise HTTPException(status_code=404, detail="Container not found. Invalid QR code.")

    container_data = container_snap.to_dict() or {}
    if container_data.get("status") == "collected":
        raise HTTPException(
            status_code=409,
            detail={
                "error": "already_collected",
                "container_id": data.container_id,
                "collected_by": container_data.get("current_collector_id"),
                "collected_at": container_data.get("last_updated"),
            },
        )

    size_litres = float(container_data.get("size_litres", 100))
    if data.volume_litres > size_litres * 1.10:
        raise HTTPException(
            status_code=400,
            detail=f"Volume ({data.volume_litres}L) exceeds capacity ({size_litres}L +10%).",
        )

    txn_id = f"TXN-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now_iso()
    payout_collector = round(data.volume_litres * 1.00, 2)
    payout_generator = round(data.volume_litres * 0.50, 2)
    photo_meta = upload_photo_to_storage(data.photo_base64, txn_id)

    cert_basis = {
        "transaction_id": txn_id,
        "container_id": data.container_id,
        "collector_id": data.collector_id.strip(),
        "generator_id": container_data.get("assigned_generator_id", "unknown"),
        "volume_litres": data.volume_litres,
        "gps_lat": data.gps_lat,
        "gps_lon": data.gps_lon,
        "timestamp": now,
    }
    cert_hash = compute_certificate_hash(cert_basis)
    signature = hashlib.sha256(f"{cert_hash}:{ADMIN_API_KEY}".encode("utf-8")).hexdigest()

    txn_payload = {
        **cert_basis,
        "photo_url": photo_meta.get("url"),
        "photo_hash": photo_meta.get("hash") or f"hash_{uuid.uuid4().hex[:8]}",
        "photo_size_bytes": photo_meta.get("size_bytes", 0),
        "payout_to_collector": payout_collector,
        "payout_to_generator": payout_generator,
        "certificate_hash": cert_hash,
    }

    cert_record = {
        "certificate_hash": cert_hash,
        "status": "success",
        "issued_at": now,
        "ledger_timestamp": now,
        "signature": signature,
        "privacy_note": "Processed under POPIA by Pelo Waste Management Ecosystem. Data is not sold.",
        "quantum_anchors": {
            "canonical_proof": CANONICAL_ANCHOR,
            "on_demand_replication": REPLICATION_ANCHOR,
        },
        "record": {
            "entry_id": txn_id,
            "container_id": data.container_id,
            "collector_id": data.collector_id.strip(),
            "owner_name": container_data.get("assigned_generator_id", "Registered Generator"),
            "area": f"{data.gps_lat:.4f}, {data.gps_lon:.4f}",
            "oil_volume": data.volume_litres,
        },
    }

    transaction = db.transaction()

    @firestore.transactional
    def commit_collection_tx(tx):
        fresh = container_ref.get(transaction=tx)
        if not fresh.exists:
            raise HTTPException(status_code=404, detail="Container not found")
        fresh_data = fresh.to_dict() or {}
        if fresh_data.get("status") == "collected":
            raise HTTPException(status_code=409, detail={"error": "already_collected", "container_id": data.container_id})

        tx.set(db.collection("transactions").document(txn_id), txn_payload)
        tx.set(db.collection("certificates").document(cert_hash), cert_record)
        tx.update(container_ref, {
            "status": "collected",
            "current_collector_id": data.collector_id.strip(),
            "last_updated": now,
            "latest_certificate_hash": cert_hash,
        })
        tx.set(
            db.collection("drivers").document(data.collector_id.strip()),
            {
                "total_collections": firestore.Increment(1),
                "total_earnings_rand": firestore.Increment(payout_collector),
                "last_collection_at": now,
            },
            merge=True,
        )
        gen_id = fresh_data.get("assigned_generator_id")
        if gen_id:
            tx.set(
                db.collection("generators").document(gen_id),
                {
                    "total_collections_received": firestore.Increment(1),
                    "total_earnings_rand": firestore.Increment(payout_generator),
                    "last_collection_at": now,
                },
                merge=True,
            )

    commit_collection_tx(transaction)

    response_payload = {
        "status": "success",
        "transaction_id": txn_id,
        "certificate_hash": cert_hash,
        "payout_collector": payout_collector,
        "payout_generator": payout_generator,
        "photo_url": photo_meta.get("url"),
        "photo_hash": photo_meta.get("hash"),
    }

    if idempotency_key:
        try:
            db.collection("idempotency_keys").document(idempotency_key).set({
                "response": response_payload,
                "status_code": 200,
                "created_at": now,
            })
        except Exception as e:
            print(f"[PELO] ⚠️ Idempotency cache write failed: {e}")

    write_audit_log("collection_logged", data.collector_id.strip(), txn_id, {"container_id": data.container_id, "certificate_hash": cert_hash})
    return response_payload

# ============================================================
# CERTIFICATE VERIFICATION (PUBLIC ZERO-TRUST ENDPOINT)
# ============================================================
@app.get("/api/v1/verify/certificate/{cert_hash}")
async def verify_certificate(cert_hash: str):
    if not SHA256_HEX_REGEX.match(cert_hash.strip()):
        raise HTTPException(status_code=400, detail="Certificate hash must be a 64-character hexadecimal SHA-256 digest.")
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")

    normalized = cert_hash.strip().lower()
    doc = db.collection("certificates").document(normalized).get()
    if not doc.exists:
        raise HTTPException(status_code=404, detail="Certificate not found in PELO ledger")

    return doc.to_dict()

# ============================================================
# ADMIN READ & STATS ENDPOINTS
# ============================================================
@app.get("/api/v1/containers")
async def get_containers(api_key: str = Depends(verify_admin_key)):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    return {"containers": [doc.to_dict() for doc in db.collection("containers").stream()]}

@app.get("/api/v1/transactions")
async def get_transactions(api_key: str = Depends(verify_admin_key)):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    return {"transactions": [doc.to_dict() for doc in db.collection("transactions").stream()]}

@app.get("/api/v1/stats")
async def get_stats(api_key: str = Depends(verify_admin_key)):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")

    containers = [c.to_dict() or {} for c in db.collection("containers").stream()]
    transactions = [t.to_dict() or {} for t in db.collection("transactions").stream()]

    active = sum(1 for c in containers if c.get("status") == "active")
    collected = sum(1 for c in containers if c.get("status") == "collected")
    total_volume = sum(float(t.get("volume_litres", 0) or 0) for t in transactions)
    total_payout_collector = sum(float(t.get("payout_to_collector", 0) or 0) for t in transactions)
    total_payout_generator = sum(float(t.get("payout_to_generator", 0) or 0) for t in transactions)

    return {
        "containers_total": len(containers),
        "containers_active": active,
        "containers_collected": collected,
        "transactions_total": len(transactions),
        "total_volume_litres": round(total_volume, 2),
        "total_payout_collector_rand": round(total_payout_collector, 2),
        "total_payout_generator_rand": round(total_payout_generator, 2),
        "timestamp": utc_now_iso(),
    }

if __name__ == "__main__":
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
