from pathlib import Path
class SampleDocumentRepo:
    def __init__(self):
        project_root = Path(__file__).resolve().parents[3]
        self.file_path = (project_root / "data" / "demo_keys" / "sample_doc_web.txt" )
    def save_sample_document(self , content : str) -> str:
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        self.file_path.write_text(content , encoding="utf-8")
        return self.file_path.name 