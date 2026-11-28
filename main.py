from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import datetime
import uuid
import qrcode
import io
import base64
import firebase_admin
from firebase_admin import credentials, firestore

# ============================================================
# INITIALIZATION
# ============================================================
# Initialize Firebase
# Ensure serviceAccountKey.json is in the same directory
try:
    cred = credentials.Certificate("serviceAccountKey.json")
    firebase_admin.initialize_app(cred)
    db = firestore.client()
    print("✅ Firebase connected.")
except Exception as e:
    print(f"❌ Firebase connection error: {e}")
    db = None

app = FastAPI(
    title="Pelo Waste Backend",
    description="Waste Management & QR Container Deposit Loop",
    version="2.0.0"
)

# CORS (Allow all frontends to connect)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ============================================================
# MODELS
# ============================================================
class ContainerCreate(BaseModel):
    size_litres: int # 25, 50, 100
    generator_id: str
    deposit_rand: int = 100

class CollectionLog(BaseModel):
    container_id: str
    collector_id: str
    volume_litres: float
    photo_base64: Optional[str] = None # Simulated photo upload
    gps_lat: float
    gps_lon: float

# ============================================================
# ENDPOINTS
# ============================================================

@app.get("/")
async def root():
    return {
        "service": "Pelo Waste",
        "version": "2.0.0",
        "status": "operational",
        "database": "connected" if db else "disconnected"
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.datetime.utcnow().isoformat()
    }

# --- 1. REGISTER CONTAINER & GENERATE QR ---
@app.post("/api/v1/containers/register")
async def register_container(data: ContainerCreate):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    
    # Generate unique container ID
    container_id = f"PELO-{data.size_litres}L-{str(uuid.uuid4())[:6].upper()}"
    
    # Generate QR Code
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(container_id)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Convert QR to Base64 for frontend to display/print
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    qr_base64 = base64.b64encode(buffered.getvalue()).decode("utf-8")
    
    # Save to Firestore
    db.collection("containers").document(container_id).set({
        "container_id": container_id,
        "size_litres": data.size_litres,
        "deposit_rand": data.deposit_rand,
        "status": "active", # active, collected, returned
        "assigned_generator_id": data.generator_id,
        "current_collector_id": None,
        "created_at": datetime.datetime.utcnow().isoformat(),
        "last_updated": datetime.datetime.utcnow().isoformat()
    })
    
    return {
        "status": "success",
        "container_id": container_id,
        "qr_code_image": qr_base64,
        "deposit_required": data.deposit_rand,
        "message": "Container registered. Print the QR sticker."
    }

# --- 2. DRIVER COLLECTS (SCAN QR & LOG) ---
@app.post("/api/v1/collection/log")
async def log_collection(data: CollectionLog):
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    
    # Verify container exists
    container_ref = db.collection("containers").document(data.container_id)
    container = container_ref.get()
    
    if not container.exists:
        raise HTTPException(status_code=404, detail="Container not found. Invalid QR code.")
    
    container_data = container.to_dict()
    
    if container_data["status"] == "collected":
        raise HTTPException(status_code=400, detail="Container already collected.")
    
    # Business Logic: Payouts
    # R1.00 per litre to the driver (collector)
    # R0.50 per litre to the generator (mechanic)
    payout_collector = round(data.volume_litres * 1.00, 2)
    payout_generator = round(data.volume_litres * 0.50, 2)
    
    # Simulate Photo Hash (In production, hash the actual base64 string)
    photo_hash = f"hash_{str(uuid.uuid4())[:8]}" if data.photo_base64 else "no_photo"
    
    # Create Transaction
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
    
    # Update Container Status
    container_ref.update({
        "status": "collected",
        "current_collector_id": data.collector_id,
        "last_updated": datetime.datetime.utcnow().isoformat()
    })
    
    return {
        "status": "success",
        "transaction_id": txn_id,
        "payout_collector": payout_collector,
        "payout_generator": payout_generator,
        "message": "Collection logged successfully."
    }

# --- 3. GET ALL CONTAINERS (Admin) ---
@app.get("/api/v1/containers")
async def get_containers():
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    
    containers_ref = db.collection("containers").stream()
    containers = []
    for doc in containers_ref:
        containers.append(doc.to_dict())
    return {"containers": containers}

# --- 4. GET ALL TRANSACTIONS (Admin) ---
@app.get("/api/v1/transactions")
async def get_transactions():
    if not db:
        raise HTTPException(status_code=503, detail="Database not connected")
    
    txns_ref = db.collection("transactions").stream()
    transactions = []
    for doc in txns_ref:
        transactions.append(doc.to_dict())
    return {"transactions": transactions}

# ============================================================
# RUN (For local testing)
# ============================================================
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
