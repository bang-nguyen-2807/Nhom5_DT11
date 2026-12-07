"""
author : Lê Tấn trình
Repository chạy bộ kịch bản kiểm thử toàn diện cho hệ thống chữ ký số ECDSA (Nhóm 5 - ĐT11).
"""

from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional


TEST_GROUPS: Dict[str, str] = {
    "NHOM_1": "Ký và xác minh hợp lệ & đối chiếu test vector",
    "NHOM_2": "Sửa tệp sau khi ký (Tampering)",
    "NHOM_3": "Đổi khóa công khai (Wrong Public Key)",
    "NHOM_4": "Trùng nonce & khôi phục khóa bí mật",
    "NHOM_5": "Đầu vào biên và đầu vào lỗi (Boundary / Invalid)",
}

TEST_CASE_CATALOG: List[Dict[str, str]] = [
    {
        "test_id": "TC01",
        "method_name": "test_01_valid_sign_and_verify_file",
        "group_code": "NHOM_1",
        "group_name": TEST_GROUPS["NHOM_1"],
        "description": "Ký và xác minh tệp văn bản hợp lệ.",
    },
    {
        "test_id": "TC02",
        "method_name": "test_02_rfc6979_reference_vector",
        "group_code": "NHOM_1",
        "group_name": TEST_GROUPS["NHOM_1"],
        "description": "Đối chiếu xác minh chữ ký chuẩn RFC 6979 (P-256 / SHA-256).",
    },
    {
        "test_id": "TC03",
        "method_name": "test_03_tampered_file_content",
        "group_code": "NHOM_2",
        "group_name": TEST_GROUPS["NHOM_2"],
        "description": "Sửa đổi nội dung tệp (thêm 1 ký tự) sau khi ký -> Xác minh thất bại.",
    },
    {
        "test_id": "TC04",
        "method_name": "test_04_wrong_public_key",
        "group_code": "NHOM_3",
        "group_name": TEST_GROUPS["NHOM_3"],
        "description": "Dùng khóa công khai khác để xác minh chữ ký -> Xác minh thất bại.",
    },
    {
        "test_id": "TC05",
        "method_name": "test_05_nonce_reuse_key_recovery",
        "group_code": "NHOM_4",
        "group_name": TEST_GROUPS["NHOM_4"],
        "description": "Mô phỏng trùng nonce k -> Khôi phục chính xác khóa bí mật d.",
    },
    {
        "test_id": "TC06",
        "method_name": "test_06_empty_file_boundary",
        "group_code": "NHOM_5",
        "group_name": TEST_GROUPS["NHOM_5"],
        "description": "Kiểm thử biên với tệp rỗng (0 byte).",
    },
    {
        "test_id": "TC07",
        "method_name": "test_07_large_file_boundary",
        "group_code": "NHOM_5",
        "group_name": TEST_GROUPS["NHOM_5"],
        "description": "Kiểm thử biên với tệp kích thước lớn (5 MB).",
    },
    {
        "test_id": "TC08",
        "method_name": "test_08_corrupted_signature_and_malformed_inputs",
        "group_code": "NHOM_5",
        "group_name": TEST_GROUPS["NHOM_5"],
        "description": "Đầu vào lỗi (chữ ký hỏng, rỗng, sai kiểu dữ liệu) không gây crash.",
    },
    {
        "test_id": "TC09",
        "method_name": "test_09_missing_input_file_safe_error",
        "group_code": "NHOM_5",
        "group_name": TEST_GROUPS["NHOM_5"],
        "description": "Tệp không tồn tại phải báo InputError có kiểm soát.",
    },
    {
        "test_id": "TC10",
        "method_name": "test_10_invalid_public_pem_safe_error",
        "group_code": "NHOM_5",
        "group_name": TEST_GROUPS["NHOM_5"],
        "description": "Khóa công khai không phải PEM phải bị từ chối an toàn.",
    },
    {
        "test_id": "TC11",
        "method_name": "test_11_distinct_nonce_prevents_reuse_detection",
        "group_code": "NHOM_5",
        "group_name": TEST_GROUPS["NHOM_5"],
        "description": "Hai nonce CSPRNG riêng phải không bị nhận diện là trùng nonce.",
    },
    {
        "test_id": "TC12",
        "method_name": "test_12_nist_sha256_known_answer",
        "group_code": "NHOM_5",
        "group_name": TEST_GROUPS["NHOM_5"],
        "description": "Đối chiếu SHA-256('abc') theo NIST FIPS 180-4.",
    },
    {
        "test_id": "TC13",
        "method_name": "test_13_file_over_configured_limit",
        "group_code": "NHOM_5",
        "group_name": TEST_GROUPS["NHOM_5"],
        "description": "Tệp vượt giới hạn cấu hình phải bị từ chối.",
    },
]


class TestSuiteRepo:
    """Truy cập và thực thi bộ kiểm thử trong tests/test_cases.py."""

    EXECUTION_TIMEOUT_SECONDS = 60

    def __init__(self) -> None:
        self.project_root = Path(__file__).resolve().parents[3]
        self.test_cases_path = self.project_root / "tests" / "test_cases.py"
        self.test_vectors_path = self.project_root / "tests" / "test_vectors.json"
        self.results_csv_path = self.project_root / "evidence" / "test_results.csv"

    def get_groups(self) -> Dict[str, str]:
        return dict(TEST_GROUPS)

    def get_test_catalog(self) -> List[Dict[str, str]]:
        return [dict(item) for item in TEST_CASE_CATALOG]

    def get_test_vectors_metadata(self) -> Dict[str, object]:
        if not self.test_vectors_path.is_file():
            raise FileNotFoundError("Không tìm thấy tệp test vector (tests/test_vectors.json).")
        with self.test_vectors_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return {
            "path": str(self.test_vectors_path),
            "metadata": data.get("metadata", {}),
            "vector_keys": [k for k in data.keys() if k != "metadata"],
        }

    def read_results_csv(self) -> List[Dict[str, str]]:
        if not self.results_csv_path.is_file():
            raise FileNotFoundError(
                "Chưa có kết quả kiểm thử (evidence/test_results.csv). Hãy chạy bộ kiểm thử trước."
            )
        with self.results_csv_path.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            return [
                {
                    "test_id": row.get("Test_ID", ""),
                    "scenario": row.get("Scenario", ""),
                    "expected": row.get("Expected", ""),
                    "actual": row.get("Actual", ""),
                    "status": row.get("Status", ""),
                }
                for row in reader
            ]

    def run_test_suite(self, method_names: Optional[List[str]] = None) -> Dict[str, object]:
        if not self.test_cases_path.is_file():
            raise FileNotFoundError("Không tìm thấy bộ kiểm thử (tests/test_cases.py).")
        if not self.test_vectors_path.is_file():
            raise FileNotFoundError("Không tìm thấy tệp test vector (tests/test_vectors.json).")

        is_filtered = bool(method_names)
        if is_filtered:
            targets = [
                f"tests.test_cases.TestDigitalSignatureSuite.{name}"
                for name in method_names
            ]
            cmd = [sys.executable, "-m", "unittest", "-v", *targets]
        else:
            cmd = [sys.executable, str(self.test_cases_path)]

        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        csv_existed_before = self.results_csv_path.is_file()
        csv_backup: Optional[bytes] = None
        if is_filtered and csv_existed_before:
            csv_backup = self.results_csv_path.read_bytes()

        start = time.perf_counter()
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self.project_root),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.EXECUTION_TIMEOUT_SECONDS,
                check=False,
            )
            duration_seconds = round(time.perf_counter() - start, 4)
            rows = self.read_results_csv() if self.results_csv_path.is_file() else []
        finally:
            if is_filtered:
                if csv_backup is not None:
                    self.results_csv_path.write_bytes(csv_backup)
                elif not csv_existed_before and self.results_csv_path.is_file():
                    self.results_csv_path.unlink()

        raw_output = "\n".join(
            part.strip() for part in (proc.stdout, proc.stderr) if part and part.strip()
        )

        return {
            "returncode": proc.returncode,
            "duration_seconds": duration_seconds,
            "rows": rows,
            "raw_output": raw_output,
            "csv_path": str(self.results_csv_path),
            "evidence_updated": not is_filtered,
        }
