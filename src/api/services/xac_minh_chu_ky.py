from src.api.repositories.xac_minh_chu_ky import XacMinhChuKyRepo


class XacMinhChuKyService:
    def __init__(self):
        self.repo = XacMinhChuKyRepo()

    def verify_sample_signature(self) -> dict:
        return self.repo.verify_sample_signature()
