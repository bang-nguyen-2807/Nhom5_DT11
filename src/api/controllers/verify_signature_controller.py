from fastapi import HTTPException
from src.api.services.verify_signature_service import VerifySignatureService


class VerifySignatureController:
    def __init__(self):
        self.service = VerifySignatureService()

    def verify_signature(
        self,
        public_key_pem: str,
        signature_base64: str,
        document_base64: str | None = None,
        document_text: str | None = None,
    ) -> dict:
        try:
            result = self.service.verify_signature(
                public_key_pem=public_key_pem,
                signature_base64=signature_base64,
                document_base64=document_base64,
                document_text=document_text,
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception:
            raise HTTPException(status_code=500, detail="Lỗi khi xác minh chữ ký.")

        if result["valid"]:
            return {
                "valid": True,
                "algorithm": "ECDSA-SHA256",
                "curve": result["curve"],
                "message": "Chữ ký HỢP LỆ.",
            }
        return {
            "valid": False,
            "algorithm": "ECDSA-SHA256",
            "curve": result["curve"],
            "message": "Chữ ký KHÔNG hợp lệ (tệp bị sửa, sai khóa công khai hoặc sai chữ ký).",
        }
