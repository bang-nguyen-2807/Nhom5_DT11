# -*- coding: utf-8 -*-
"""
Module: config_loader.py
Author: Tịnh
Mô tả: Nạp và kiểm tra tính hợp lệ của tệp cấu hình (config/settings.json)
cho đề tài ĐT11 (Chữ ký số ECDSA & lỗi tái dùng nonce).
Chỉ quản lý tham số chạy và đường dẫn tệp; tuyệt đối không viết cứng khóa/mật khẩu.
"""

import json
import os
from typing import Any, Dict

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "settings.json")

FALLBACK_CONFIG: Dict[str, Any] = {
    "crypto": {
        "default_curve": "SECP256R1",
        "supported_curves": ["SECP256R1", "SECP384R1", "SECP256K1"],
        "hash_algorithm": "SHA-256",
        "chunk_size_bytes": 4096,
        "nonce_defense": "RFC6979",
    },
    "paths": {
        "demo_keys_dir": "data/demo_keys",
        "private_key_file": "data/demo_keys/private_key.pem",
        "public_key_file": "data/demo_keys/public_key.pem",
        "keys_warning_file": "data/demo_keys/README_KEYS.txt",
        "sample_files_dir": "data/sample_files",
        "default_sample_file": "data/sample_files/sample_document.txt",
        "evidence_dir": "evidence",
        "attack_defense_proof": "evidence/attack_defense_proof.txt",
        "benchmark_results": "evidence/benchmark_results.txt",
    },
    "demo": {
        "msg1_default": "Hop dong so 01 - Chuyen nhuong tai san tri gia 500 trieu VND",
        "msg2_default": "Quyet dinh so 02 - Bo nhiem nhan su cap cao Phong Ky Thuat",
        "benchmark_iterations": 50,
    },
}


def load_config(config_path: str = DEFAULT_CONFIG_PATH) -> Dict[str, Any]:
    """
    Author: Tịnh
    Đọc cấu hình từ tệp JSON. Nếu tệp thiếu, rỗng hoặc sai định dạng,
    trả về cấu hình mặc định an toàn và in cảnh báo rõ ràng (không crash).
    """
    if not os.path.exists(config_path):
        print(f"[CẢNH BÁO - config] Không tìm thấy tệp cấu hình '{config_path}'. Dùng cấu hình mặc định.")
        return FALLBACK_CONFIG.copy()

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        if not isinstance(data, dict):
            print("[CẢNH BÁO - config] Cấu hình không đúng định dạng JSON object. Dùng cấu hình mặc định.")
            return FALLBACK_CONFIG.copy()

        # Kiểm tra đường cong hợp lệ
        crypto_cfg = data.get("crypto", {})
        supported = crypto_cfg.get("supported_curves", FALLBACK_CONFIG["crypto"]["supported_curves"])
        default_curve = str(crypto_cfg.get("default_curve", "SECP256R1")).upper()
        if default_curve not in supported:
            print(f"[CẢNH BÁO - config] Đường cong '{default_curve}' không nằm trong danh sách hỗ trợ. Chuyển về SECP256R1.")
            crypto_cfg["default_curve"] = "SECP256R1"

        return data
    except json.JSONDecodeError as e:
        print(f"[LỖI - config] Tệp cấu hình JSON bị lỗi cú pháp: {e}. Dùng cấu hình mặc định.")
        return FALLBACK_CONFIG.copy()
    except OSError as e:
        print(f"[LỖI I/O - config] Không thể đọc tệp cấu hình: {e}. Dùng cấu hình mặc định.")
        return FALLBACK_CONFIG.copy()


def resolve_path(relative_path: str, root_dir: str = PROJECT_ROOT) -> str:
    """
    Author: Tịnh
    Chuyển đường dẫn tương đối trong settings.json thành đường dẫn tuyệt đối theo thư mục gốc dự án.
    """
    if os.path.isabs(relative_path):
        return relative_path
    return os.path.normpath(os.path.join(root_dir, relative_path))
