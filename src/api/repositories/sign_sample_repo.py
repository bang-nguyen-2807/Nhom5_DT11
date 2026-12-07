from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class SignSampleRepo:
    MAX_FILE_SIZE = 100 * 1024 * 1024

    def __init__(self):
        project_root = Path(__file__).resolve().parents[3]
        demo_dir = project_root / "data" / "demo_keys"
        self.document_path = demo_dir / "sample_doc_web.txt"
        self.private_key_path = demo_dir / "private.pem"
        self.signature_path = demo_dir / "sample_doc_web.txt.sig"

    def sign_sample_document(self) -> dict:
        if not self.document_path.is_file():
            raise FileNotFoundError("Chưa có văn bản mẫu để ký.")
        if not self.private_key_path.is_file():
            raise FileNotFoundError("Hãy tạo cặp khóa demo trước khi ký.")
        if self.document_path.stat().st_size > self.MAX_FILE_SIZE:
            raise ValueError("Tệp văn bản vượt quá giới hạn 100 MB.")

        document = self.document_path.read_bytes()
        try:
            private_key = serialization.load_pem_private_key(
                self.private_key_path.read_bytes(), password=None
            )
        except (ValueError, TypeError) as exc:
            raise ValueError("Khóa riêng không hợp lệ hoặc có mật khẩu.") from exc

        if not isinstance(private_key, ec.EllipticCurvePrivateKey):
            raise ValueError("Tệp khóa không phải khóa riêng ECDSA.")

        signature = private_key.sign(document, ec.ECDSA(hashes.SHA256()))
        self.signature_path.write_bytes(signature)

        return {
            "filename": self.document_path.name,
            "signature_filename": self.signature_path.name,
            "signature_bytes": len(signature),
            "document_bytes": len(document),
        }