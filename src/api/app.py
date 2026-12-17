from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from src.api.routers.document import router as document
from src.api.routers.keys import router as keys
from src.api.routers.tdnonce import router as tdnonce
from src.api.routers.signatures import router as signatures
from src.api.routers.xac_minh_chu_ky import router as xac_minh_chu_ky
from fastapi.middleware.cors import CORSMiddleware
from src.api.routers.test_suite import router as test_suite
app = FastAPI(title="DT11 ECDSA Demo")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(document)
app.include_router(keys)
app.include_router(signatures)
app.include_router(xac_minh_chu_ky)
app.include_router(tdnonce)
app.include_router(test_suite)

frontend_dir = Path(__file__).resolve().parents[2] / "frontend"
app.mount("/", StaticFiles(directory=frontend_dir, html=True), name="frontend")