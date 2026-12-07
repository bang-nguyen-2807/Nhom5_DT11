"""Router minh họa dấu hiệu tái dùng nonce bằng bản ghi giả lập."""
from enum import Enum

from fastapi import APIRouter
from pydantic import BaseModel


class Scenario(str, Enum):
    reused = "trung_r"
    distinct = "khac_r"
    duplicate = "lap_ban_ghi"


class DemoRequest(BaseModel):
    scenario: Scenario = Scenario.reused


class NonceRepo:
    def sample(self, scenario: Scenario) -> list:
        # Hai bản ghi giả lập thuộc cùng một khóa ký.
        first = {"document": "Đơn hàng A", "r": 11, "s": 7}
        if scenario == Scenario.duplicate:
            return [first, first.copy()]
        second_r = 11 if scenario == Scenario.reused else 5
        return [first, {"document": "Đơn hàng B", "r": second_r, "s": 9}]


class NonceService:
    def __init__(self):
        self.repo = NonceRepo()

    def simulate(self, scenario: Scenario) -> dict:
        first, second = self.repo.sample(scenario)
        same_r = first["r"] == second["r"]
        alert = same_r and first["document"] != second["document"]
        if alert:
            message = "Hai tài liệu khác nhau có cùng r. Cần kiểm tra việc tái dùng nonce."
        elif first == second:
            message = "Đây là hai bản sao của cùng một bản ghi chữ ký."
        else:
            message = "Hai bản ghi có r khác nhau."
        return {
            "scenario": scenario,
            "records": [first, second],
            "same_r": same_r,
            "nonce_reuse_alert": alert,
            "message": message,
        }


class NonceController:
    def __init__(self):
        self.service = NonceService()

    def simulate(self, request: DemoRequest) -> dict:
        return self.service.simulate(request.scenario)


router = APIRouter(prefix="/api/nonce", tags=["Nonce"])
controller = NonceController()


@router.post("/simulate", summary="So sánh hai bản ghi chữ ký giả lập")
def simulate_nonce(request: DemoRequest) -> dict:
    return controller.simulate(request)
