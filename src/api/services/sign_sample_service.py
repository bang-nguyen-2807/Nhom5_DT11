from src.api.repositories.sign_sample_repo import SignSampleRepo


class SignSampleService:
    def __init__(self):
        self.repo = SignSampleRepo()

    def sign_sample_document(self) -> dict:
        return self.repo.sign_sample_document()