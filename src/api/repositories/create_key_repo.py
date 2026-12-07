from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
class KeyRepo:
    def __init__(self):
        project_root = Path(__file__).resolve().parents[3]
        self.key_dir = project_root / "data" / "demo_keys"
    def save_keypair(self)-> dict:
        private_key = ec.generate_private_key(ec.SECP256R1())
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.key_dir.mkdir(parents=True, exist_ok=True)
        (self.key_dir / "private.pem").write_bytes(private_pem)
        (self.key_dir / "public.pem").write_bytes(public_pem)
        return {
            "private_key_path": str(self.key_dir / "private.pem"),
            "public_key_path": str(self.key_dir / "public.pem"),
        }