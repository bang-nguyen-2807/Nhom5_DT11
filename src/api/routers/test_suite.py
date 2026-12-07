"""
author : Lê Tấn trình
Router FastAPI cho chức năng chạy bộ kiểm thử toàn diện hệ thống chữ ký số ECDSA (Nhóm 5 - ĐT11).
"""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Body, Query
from pydantic import BaseModel, Field

from src.api.controllers.test_suite_controller import TestSuiteController


class RunTestSuiteRequest(BaseModel):
    """Tùy chọn lọc khi chạy bộ kiểm thử (để trống để chạy toàn bộ 13 ca)."""

    test_ids: Optional[List[str]] = Field(
        default=None,
        description="Danh sách mã ca kiểm thử cần chạy (ví dụ: ['TC01', 'TC05']).",
    )
    group: Optional[str] = Field(
        default=None,
        description="Mã nhóm kiểm thử (NHOM_1 .. NHOM_5).",
    )


router = APIRouter(prefix="/api/tests", tags=["tests"])
controller = TestSuiteController()


@router.get("", summary="Liệt kê 13 kịch bản kiểm thử ECDSA")
def list_test_cases_router(
    group: Optional[str] = Query(
        default=None,
        description="Lọc theo mã nhóm (NHOM_1 .. NHOM_5).",
    ),
) -> dict:
    return controller.list_test_cases(group=group)


@router.post("/run", summary="Chạy bộ kiểm thử ECDSA (tests/test_cases.py)")
def run_test_suite_router(
    body: Optional[RunTestSuiteRequest] = Body(default=None),
) -> dict:
    test_ids = body.test_ids if body is not None else None
    group = body.group if body is not None else None
    return controller.run_test_suite(test_ids=test_ids, group=group)


@router.get("/results", summary="Đọc kết quả chạy bộ kiểm thử gần nhất")
def get_latest_test_results_router() -> dict:
    return controller.get_latest_results()
