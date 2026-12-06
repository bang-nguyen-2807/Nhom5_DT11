from fastapi import APIRouter
from src.api.controllers.create_key_controller import CreateKeyController
router = APIRouter(prefix="/api/keys", tags=["keys"])
controller = CreateKeyController()
@router.post("/createKeyPair")
def create_keypair_router():
    return controller.create_keypair()