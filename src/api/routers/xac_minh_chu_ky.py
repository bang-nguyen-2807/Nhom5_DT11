from fastapi import APIRouter

from src.api.controllers.xac_minh_chu_ky import XacMinhChuKyController


router = APIRouter(prefix="/api/signatures", tags=["signatures"])
controller = XacMinhChuKyController()


@router.post("/verify-sample")
def verify_sample_signature_router():
    return controller.verify_sample_signature()
