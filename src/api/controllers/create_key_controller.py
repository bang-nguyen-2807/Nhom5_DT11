from fastapi import HTTPException
from src.api.services.create_key_service import KeyService
class CreateKeyController:
    def __init__(self):
        self.key_service = KeyService()
    def create_keypair(self) -> dict:
        try:
            key = self.key_service.generate_demo_keypair()
            return{
                "message": "Đã tạo cặp khóa ECDSA P-256.",
                "algorithm": "ECDSA-P256-SHA256",
                "private_key": key["private_key_path"],
                "public_key": key["public_key_path"],
                "warning": "Chỉ dùng cho mục đích demo.",
            }
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))