import base64
import binascii
from src.api.repositories.verify_signature_repo import VerifySignatureRepo

MAX_FILE_BYTES = 100 * 1024 * 1024  # 100 MB


class VerifySignatureService:
    def __init__(self):
        self.repo = VerifySignatureRepo()

    def verify_signature(
        self,
        public_key_pem: str,
        signature_base64: str,
        document_base64: str | None = None,
        document_text: str | None = None,
    ) -> dict:
        if not public_key_pem.strip():
            raise ValueError("Vui lòng cung cấp khóa công khai (PEM).")

        if document_base64 is not None and document_base64 != "":
            try:
                document_bytes = base64.b64decode(document_base64, validate=True)
            except (binascii.Error, ValueError):
                raise ValueError("Dữ liệu tệp văn bản (Base64) không hợp lệ.")
        elif document_text is not None and document_text != "":
            document_bytes = document_text.encode("utf-8")
        else:
            raise ValueError("Vui lòng chọn tệp hoặc nhập nội dung văn bản cần xác minh.")

        if len(document_bytes) > MAX_FILE_BYTES:
            raise ValueError("Tệp vượt quá giới hạn 100 MB.")

        sig_raw = signature_base64.strip()
        if not sig_raw:
            raise ValueError("Vui lòng cung cấp chữ ký.")

        try:
            signature_bytes = base64.b64decode(sig_raw, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("Chữ ký Base64 không hợp lệ.")

        if not signature_bytes:
            raise ValueError("Chữ ký không được để trống.")

        return self.repo.verify(
            public_key_pem=public_key_pem,
            document_bytes=document_bytes,
            signature_bytes=signature_bytes,
        )
