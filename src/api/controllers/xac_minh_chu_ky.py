from fastapi import HTTPException

from src.api.services.xac_minh_chu_ky import XacMinhChuKyService


class XacMinhChuKyController:
    def __init__(self):
        self.service = XacMinhChuKyService()

    def verify_sample_signature(self) -> dict:
        try:
            result = self.service.verify_sample_signature()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=500,
                detail="Không thể đọc văn bản, khóa công khai hoặc chữ ký.",
            ) from exc

        message = (
            "Chữ ký HỢP LỆ."
            if result["valid"]
            else "Chữ ký KHÔNG hợp lệ (tệp bị sửa, sai khóa công khai hoặc sai chữ ký)."
        )

        return {
            "message": message,
            "algorithm": "ECDSA-P256-SHA256",
            **result,
        }
