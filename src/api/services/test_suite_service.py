"""
author : Lê Tấn trình
Service điều phối chạy bộ kịch bản kiểm thử toàn diện cho hệ thống chữ ký số ECDSA (Nhóm 5 - ĐT11).
"""

from __future__ import annotations

from typing import Dict, List, Optional

from src.api.repositories.test_suite_repo import TestSuiteRepo


class TestSuiteService:
    """Nghiệp vụ liệt kê, thực thi và tổng hợp kết quả bộ kiểm thử ECDSA."""

    AUTHOR = "Lê Tấn trình"
    SUITE_NAME = "TestDigitalSignatureSuite"
    DESCRIPTION = (
        "Bộ kịch bản kiểm thử toàn diện cho hệ thống chữ ký số ECDSA (Nhóm 5 - ĐT11)."
    )

    def __init__(self) -> None:
        self.repo = TestSuiteRepo()

    def _normalize_group(self, group: str, valid_groups: Dict[str, str]) -> str:
        normalized = group.strip().upper()
        if normalized not in valid_groups:
            supported = ", ".join(valid_groups.keys())
            raise ValueError(
                f"Nhóm kiểm thử '{group}' không hợp lệ. Các nhóm hỗ trợ: {supported}."
            )
        return normalized

    def _enrich_rows(
        self, rows: List[Dict[str, str]], catalog_by_id: Dict[str, Dict[str, str]]
    ) -> List[Dict[str, str]]:
        enriched: List[Dict[str, str]] = []
        for row in rows:
            meta = catalog_by_id.get(row["test_id"], {})
            enriched.append(
                {
                    **row,
                    "group_code": meta.get("group_code", ""),
                    "group_name": meta.get("group_name", ""),
                    "method_name": meta.get("method_name", ""),
                }
            )
        return enriched

    @staticmethod
    def _summarize_rows(rows: List[Dict[str, str]]) -> Dict[str, int]:
        total = len(rows)
        passed = sum(1 for row in rows if row.get("status") == "PASS")
        failed = total - passed
        return {"total": total, "passed": passed, "failed": failed}

    def list_test_cases(self, group: Optional[str] = None) -> Dict[str, object]:
        groups = self.repo.get_groups()
        catalog = self.repo.get_test_catalog()

        if group is not None and group.strip():
            normalized_group = self._normalize_group(group, groups)
            catalog = [c for c in catalog if c["group_code"] == normalized_group]

        vectors_info = self.repo.get_test_vectors_metadata()
        return {
            "author": self.AUTHOR,
            "suite_name": self.SUITE_NAME,
            "description": self.DESCRIPTION,
            "total_cases": len(catalog),
            "groups": [
                {"group_code": code, "group_name": name}
                for code, name in groups.items()
            ],
            "test_cases": catalog,
            "vectors": vectors_info,
        }

    def run_test_suite(
        self,
        test_ids: Optional[List[str]] = None,
        group: Optional[str] = None,
    ) -> Dict[str, object]:
        groups = self.repo.get_groups()
        catalog = self.repo.get_test_catalog()
        catalog_by_id = {item["test_id"]: item for item in catalog}

        selected = catalog
        if group is not None and group.strip():
            normalized_group = self._normalize_group(group, groups)
            selected = [c for c in selected if c["group_code"] == normalized_group]

        if test_ids is not None and len(test_ids) > 0:
            normalized_ids: List[str] = []
            seen = set()
            for raw_id in test_ids:
                tid = raw_id.strip().upper()
                if not tid:
                    continue
                if tid not in catalog_by_id:
                    supported = ", ".join(catalog_by_id.keys())
                    raise ValueError(
                        f"Mã ca kiểm thử '{raw_id}' không tồn tại. Hỗ trợ: {supported}."
                    )
                if tid not in seen:
                    seen.add(tid)
                    normalized_ids.append(tid)

            if not normalized_ids:
                raise ValueError("Danh sách mã ca kiểm thử không được rỗng.")

            selected = [c for c in selected if c["test_id"] in seen]

        if not selected:
            raise ValueError(
                "Không có ca kiểm thử nào khớp với bộ lọc nhóm và danh sách mã đã chọn."
            )

        is_full_suite = len(selected) == len(catalog)
        method_names = None if is_full_suite else [c["method_name"] for c in selected]

        exec_result = self.repo.run_test_suite(method_names=method_names)
        enriched_rows = self._enrich_rows(exec_result["rows"], catalog_by_id)
        summary = self._summarize_rows(enriched_rows)
        all_passed = (
            exec_result["returncode"] == 0
            and summary["failed"] == 0
            and summary["total"] > 0
        )

        return {
            "author": self.AUTHOR,
            "suite_name": self.SUITE_NAME,
            "description": self.DESCRIPTION,
            "mode": "full" if is_full_suite else "filtered",
            "all_passed": all_passed,
            "returncode": exec_result["returncode"],
            "duration_seconds": exec_result["duration_seconds"],
            "evidence_csv": exec_result["csv_path"],
            "evidence_updated": exec_result["evidence_updated"],
            **summary,
            "results": enriched_rows,
            "raw_output": exec_result["raw_output"],
        }

    def get_latest_results(self) -> Dict[str, object]:
        catalog = self.repo.get_test_catalog()
        catalog_by_id = {item["test_id"]: item for item in catalog}
        rows = self.repo.read_results_csv()
        enriched_rows = self._enrich_rows(rows, catalog_by_id)
        summary = self._summarize_rows(enriched_rows)
        return {
            "author": self.AUTHOR,
            "suite_name": self.SUITE_NAME,
            "description": self.DESCRIPTION,
            "all_passed": summary["failed"] == 0 and summary["total"] > 0,
            "evidence_csv": str(self.repo.results_csv_path),
            **summary,
            "results": enriched_rows,
        }
