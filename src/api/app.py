from fastapi import FastAPI
from src.api.routers.document import router as document
from src.api.routers.keys import router as keys
from src.api.routers.signature import router as signature
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="DT11 ECDSA Demo")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "null",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(document)
app.include_router(keys)
app.include_router(signature)