from fastapi import APIRouter

from src.api.controllers.sign_sample_controller import SignSampleController


router = APIRouter(prefix="/api/signatures", tags=["signatures"])
controller = SignSampleController()


@router.post("/sign-sample")
def sign_sample_document_router():
    return controller.sign_sample_document()