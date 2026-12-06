from src.api.repositories.write_sample_document_repo import(SampleDocumentRepo) 
class SampleDocumentService:
    def __init__(self):
        self.repo = SampleDocumentRepo()
    def save_sample_document(self , content : str) -> str:
        if not content.strip():
            raise ValueError("Nội dung văn bản không được để trống.")
        return self.repo.save_sample_document(content)
