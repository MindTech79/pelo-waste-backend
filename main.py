"""
Pelo Waste Backend v2.0
QR Container Deposit Loop
No Quantum. No Hype. Just Waste.
"""

import os
import uuid
import datetime
import io
import base64
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import firebase_admin
from firebase_admin import credentials, firestore
import qrcode
import uvicorn

# ============================================================
# FIREBASE INITIALIZATION (Bulletproof — Stolen from Old Main)
# ============================================================
db = None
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
        firebase_admin.initialize_app(cred)
        db = firestore.client()
        firebase_ready = True
        print("[PELO] ✅ Firebase Admin initialized successfully.")
    except Exception as e:
        print(f"[PELO] ❌ Firebase Admin initialization failed: {e}")
        db = None
else:
    print("[PELO] ❌ No firebase-service-account.json found in any expected location.")
    print("[PELO]    Checked: " + ", ".join(possible_paths))

# ============================================================
# FASTAPI APP
# ============================================================
app = FastAPI(
    title="Pelo Waste Backend",
    description="Waste Management & QR Container Deposit Loop",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ============================================================
# DATA MODELS
# ============================================================
class ContainerCreate(BaseModel):
    size_litres: int
    generator_id: str
    deposit_rand: int = 100

class CollectionLog(BaseModel):
    container_id: str
    collector_id: str
    volume_litres: float
    photo_base64: Optional[str] = None
    gps_lat: float
    gps_lon: float

# ============================================================
# ROOT & HEALTH
# ============================================================
@app.get("/")
async def root():
    return {
        "service": "Pelo Waste",
        "version": "2.0.0",
        "status": "operational",
        "database": "connected" if firebase_ready else "disconnected"
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "database": "connected" if firebase_ready else "disconnected",
        "timestamp": datetime.datetime.utcnow().isoformat()
    }

# ============================================================
# CONTAINER REGISTRATION
# ============================================================
@app.post("/api/v1/containers/register")
async def register_container(data: ContainerCreate):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")

    container_id = f"PELO-{data.size_litres}L-{str(uuid.uuid4())[:6].upper()}"

    # Generate QR Code
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(container_id)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")

    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    qr_base64 = base64.b64encode(buffered.getvalue()).decode("utf-8")

    # Save to Firestore
    db.collection("containers").document(container_id).set({
        "container_id": container_id,
        "size_litres": data.size_litres,
        "deposit_rand": data.deposit_rand,
        "status": "active",
        "assigned_generator_id": data.generator_id,
        "current_collector_id": None,
        "created_at": datetime.datetime.utcnow().isoformat(),
        "last_updated": datetime.datetime.utcnow().isoformat()
    })

    return {
        "status": "success",
        "container_id": container_id,
        "qr_code_image": qr_base64,
        "deposit_required": data.deposit_rand
    }

# ============================================================
# COLLECTION LOG
# ============================================================
@app.post("/api/v1/collection/log")
async def log_collection(data: CollectionLog):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")

    container_ref = db.collection("containers").document(data.container_id)
    container = container_ref.get()

    if not container.exists:
        raise HTTPException(status_code=404, detail="Container not found. Invalid QR code.")

    container_data = container.to_dict()

    if container_data["status"] == "collected":
        raise HTTPException(status_code=400, detail="Container already collected.")

    # Business Logic
    payout_collector = round(data.volume_litres * 1.00, 2)
    payout_generator = round(data.volume_litres * 0.50, 2)
    photo_hash = f"hash_{str(uuid.uuid4())[:8]}" if data.photo_base64 else "no_photo"

    txn_id = f"TXN-{str(uuid.uuid4())[:8]}"
    db.collection("transactions").document(txn_id).set({
        "transaction_id": txn_id,
        "container_id": data.container_id,
        "generator_id": container_data["assigned_generator_id"],
        "collector_id": data.collector_id,
        "volume_litres": data.volume_litres,
        "photo_hash": photo_hash,
        "gps_lat": data.gps_lat,
        "gps_lon": data.gps_lon,
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "payout_to_collector": payout_collector,
        "payout_to_generator": payout_generator
    })

    container_ref.update({
        "status": "collected",
        "current_collector_id": data.collector_id,
        "last_updated": datetime.datetime.utcnow().isoformat()
    })

    return {
        "status": "success",
        "transaction_id": txn_id,
        "payout_collector": payout_collector,
        "payout_generator": payout_generator
    }

# ============================================================
# GET DATA (Admin)
# ============================================================
@app.get("/api/v1/containers")
async def get_containers():
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    containers_ref = db.collection("containers").stream()
    return {"containers": [doc.to_dict() for doc in containers_ref]}

@app.get("/api/v1/transactions")
async def get_transactions():
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    txns_ref = db.collection("transactions").stream()
    return {"transactions": [doc.to_dict() for doc in txns_ref]}

# ============================================================
# RUN
# ============================================================
if __name__ == "__main__":
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
