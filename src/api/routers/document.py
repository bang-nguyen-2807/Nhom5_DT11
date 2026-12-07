from fastapi import APIRouter
from pydantic import BaseModel, Field
from src.api.controllers.write_sample_document_controller import(
    save_sample_document
)
router = APIRouter(prefix="/api/documents", tags=["documents"])
class SampleDocument(BaseModel):
    content: str = Field(max_length=100_000)
@router.put("/sample")
def save_sample_document_router(body: SampleDocument):
    return save_sample_document(body.content)