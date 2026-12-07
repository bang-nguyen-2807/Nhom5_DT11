from fastapi import HTTPException

from src.api.services.sign_sample_service import SignSampleService


class SignSampleController:
    def __init__(self):
        self.service = SignSampleService()

    def sign_sample_document(self) -> dict:
        try:
            result = self.service.sign_sample_document()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=500,
                detail="Không thể đọc văn bản hoặc ghi chữ ký.",
            ) from exc

        return {
            "message": "Đã ký văn bản bằng ECDSA P-256 / SHA-256.",
            "algorithm": "ECDSA-P256-SHA256",
            **result,
        }