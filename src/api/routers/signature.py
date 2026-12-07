from fastapi import APIRouter
from pydantic import BaseModel, Field
from src.api.controllers.verify_signature_controller import VerifySignatureController

router = APIRouter(prefix="/api/signatures", tags=["signatures"])
controller = VerifySignatureController()


class VerifySignatureRequest(BaseModel):
    public_key_pem: str = Field(min_length=1, max_length=20_000)
    signature_base64: str = Field(min_length=1, max_length=20_000)
    document_base64: str | None = Field(default=None)
    document_text: str | None = Field(default=None, max_length=100_000)


@router.post("/verify")
def verify_signature_router(body: VerifySignatureRequest):
    return controller.verify_signature(
        public_key_pem=body.public_key_pem,
        signature_base64=body.signature_base64,
        document_base64=body.document_base64,
        document_text=body.document_text,
    )
