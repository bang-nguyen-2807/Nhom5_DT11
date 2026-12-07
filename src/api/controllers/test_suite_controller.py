"""
author : Lê Tấn trình
Controller xử lý HTTP request/response cho bộ kịch bản kiểm thử ECDSA (Nhóm 5 - ĐT11).
"""

from __future__ import annotations

import subprocess
from typing import List, Optional

from fastapi import HTTPException

from src.api.services.test_suite_service import TestSuiteService


class TestSuiteController:
    """Điều khiển các API danh sách, chạy kiểm thử và đọc kết quả kiểm thử."""

    def __init__(self) -> None:
        self.service = TestSuiteService()

    def list_test_cases(self, group: Optional[str] = None) -> dict:
        try:
            result = self.service.list_test_cases(group=group)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=500,
                detail="Không thể đọc danh sách kịch bản hoặc test vector.",
            ) from exc

        return {
            "message": f"Đã tải {result['total_cases']} kịch bản kiểm thử ECDSA.",
            "algorithm": "ECDSA-P256-SHA256",
            **result,
        }

    def run_test_suite(
        self,
        test_ids: Optional[List[str]] = None,
        group: Optional[str] = None,
    ) -> dict:
        try:
            result = self.service.run_test_suite(test_ids=test_ids, group=group)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except subprocess.TimeoutExpired as exc:
            raise HTTPException(
                status_code=504,
                detail="Quá thời gian thực thi bộ kiểm thử.",
            ) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=500,
                detail="Không thể thực thi bộ kiểm thử hoặc đọc kết quả CSV.",
            ) from exc

        if result["all_passed"]:
            message = (
                f"Bộ kiểm thử hoàn tất: {result['passed']}/{result['total']} "
                "ca kiểm thử ĐẠT (PASS)."
            )
        else:
            message = (
                f"Bộ kiểm thử hoàn tất: {result['passed']}/{result['total']} "
                f"ca ĐẠT, {result['failed']} ca THẤT BẠI (FAIL)."
            )

        return {
            "message": message,
            "algorithm": "ECDSA-P256-SHA256",
            **result,
        }

    def get_latest_results(self) -> dict:
        try:
            result = self.service.get_latest_results()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=500,
                detail="Không thể đọc tệp kết quả kiểm thử (evidence/test_results.csv).",
            ) from exc

        return {
            "message": (
                f"Kết quả kiểm thử gần nhất: {result['passed']}/{result['total']} "
                "ca kiểm thử ĐẠT (PASS)."
            ),
            "algorithm": "ECDSA-P256-SHA256",
            **result,
        }
