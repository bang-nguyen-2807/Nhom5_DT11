from src.api.repositories.create_key_repo import KeyRepo
class KeyService:
    def __init__(self):
        self.key_repo = KeyRepo()
    def generate_demo_keypair(self) -> dict:
        return self.key_repo.save_keypair()