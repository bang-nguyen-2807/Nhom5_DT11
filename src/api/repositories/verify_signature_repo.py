from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class VerifySignatureRepo:
    def verify(
        self,
        public_key_pem: str,
        document_bytes: bytes,
        signature_bytes: bytes,
    ) -> dict:
        try:
            key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        except (ValueError, TypeError) as e:
            raise ValueError(f"Khóa công khai không hợp lệ: {e}")

        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError("Khóa công khai không phải khóa ECDSA.")

        try:
            key.verify(signature_bytes, document_bytes, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return {"valid": False, "curve": key.curve.name}

        return {"valid": True, "curve": key.curve.name}
