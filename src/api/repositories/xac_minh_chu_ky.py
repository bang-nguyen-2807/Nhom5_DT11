from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class XacMinhChuKyRepo:
    MAX_FILE_SIZE = 100 * 1024 * 1024

    def __init__(self):
        project_root = Path(__file__).resolve().parents[3]
        demo_dir = project_root / "data" / "demo_keys"
        self.document_path = demo_dir / "sample_doc_web.txt"
        self.public_key_path = demo_dir / "public.pem"
        self.signature_path = demo_dir / "sample_doc_web.txt.sig"

    def verify_sample_signature(self) -> dict:
        if not self.document_path.is_file():
            raise FileNotFoundError("Chưa có văn bản mẫu để xác minh.")
        if not self.public_key_path.is_file():
            raise FileNotFoundError("Hãy tạo cặp khóa demo trước khi xác minh.")
        if not self.signature_path.is_file():
            raise FileNotFoundError("Chưa có tệp chữ ký để xác minh.")
        if self.document_path.stat().st_size > self.MAX_FILE_SIZE:
            raise ValueError("Tệp văn bản vượt quá giới hạn 100 MB.")
        if self.signature_path.stat().st_size > self.MAX_FILE_SIZE:
            raise ValueError("Tệp chữ ký vượt quá giới hạn 100 MB.")

        document = self.document_path.read_bytes()
        signature = self.signature_path.read_bytes()

        try:
            public_key = serialization.load_pem_public_key(
                self.public_key_path.read_bytes()
            )
        except (ValueError, TypeError) as exc:
            raise ValueError("Khóa công khai không hợp lệ.") from exc

        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            raise ValueError("Tệp khóa không phải khóa công khai ECDSA.")

        try:
            public_key.verify(signature, document, ec.ECDSA(hashes.SHA256()))
            valid = True
        except InvalidSignature:
            valid = False

        return {
            "valid": valid,
            "filename": self.document_path.name,
            "signature_filename": self.signature_path.name,
            "public_key_filename": self.public_key_path.name,
            "document_bytes": len(document),
            "signature_bytes": len(signature),
        }
