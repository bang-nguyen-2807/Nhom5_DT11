from fastapi import HTTPException
from src.api.services.write_sample_document_service import SampleDocumentService
service = SampleDocumentService()
def save_sample_document(content: str) -> str:
    try:
        filename = service.save_sample_document(content)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail="Lỗi khi lưu văn bản mẫu.")
    return {
        "message": "Đã lưu văn bản.",
        "filename": filename,
        "characters": len(content),
    }