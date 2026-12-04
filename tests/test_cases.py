"author : Lê Tấn trình"
"Bộ kịch bản kiểm thử toàn diện cho hệ thống chữ ký số ECDSA (Nhóm 5 - ĐT11)."
import csv
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

# Thêm thư mục src vào sys.path để import module của nhóm nếu cần
ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import main as app_main  # noqa: E402
import nonce_recovery as nonce_demo  # noqa: E402


def sign_data(private_key, data: bytes) -> bytes:
    """Hàm ký số ECDSA-SHA256 chuẩn."""
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))


def verify_data(public_key, data: bytes, signature: bytes) -> bool:
    """Hàm xác minh chữ ký ECDSA-SHA256, trả về True/False an toàn."""
    if not signature or not isinstance(data, (bytes, bytearray)):
        return False
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def recover_private_key_from_reused_nonce(
    z1: int, z2: int, r: int, s1: int, s2: int, n: int
) -> int:
    """
    Khôi phục khóa bí mật d khi hai chữ ký dùng chung nonce k:
        k = (z1 - z2) * (s1 - s2)^(-1) mod n
        d = (s1 * k - z1) * r^(-1) mod n
    """
    if r <= 0 or r >= n or s1 == s2:
        raise ValueError("Tham số chữ ký không hợp lệ hoặc không trùng nonce.")
    s_diff_inv = pow((s1 - s2) % n, -1, n)
    k = ((z1 - z2) * s_diff_inv) % n
    r_inv = pow(r, -1, n)
    d = ((s1 * k - z1) * r_inv) % n
    return d


class TestDigitalSignatureSuite(unittest.TestCase):
    """Bộ kịch bản kiểm thử toàn diện cho hệ thống chữ ký số ECDSA (Nhóm 5 - ĐT11)."""

    results_log = []

    @classmethod
    def setUpClass(cls):
        # Nạp bộ test vector đối chiếu
        vector_path = Path(__file__).resolve().parent / "test_vectors.json"
        with open(vector_path, "r", encoding="utf-8") as f:
            cls.vectors = json.load(f)

        # Sinh cặp khóa thử nghiệm P-256 (SECP256R1)
        cls.private_key = ec.generate_private_key(ec.SECP256R1())
        cls.public_key = cls.private_key.public_key()

        # Sinh cặp khóa thứ 2 để kiểm thử trường hợp đổi khóa công khai
        cls.other_private_key = ec.generate_private_key(ec.SECP256R1())
        cls.other_public_key = cls.other_private_key.public_key()

        # Tạo tệp mẫu tạm thời
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.sample_file = Path(cls.temp_dir.name) / "sample_test.txt"
        cls.sample_file.write_bytes(b"Noi dung van ban quan trong cua Nhom 5 - DT11.")

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()
        # Xuất kết quả kiểm thử ra evidence/test_results.csv
        evidence_dir = ROOT_DIR / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        csv_path = evidence_dir / "test_results.csv"
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f, fieldnames=["Test_ID", "Scenario", "Expected", "Actual", "Status"]
            )
            writer.writeheader()
            writer.writerows(cls.results_log)

    def log_result(self, test_id: str, scenario: str, expected: str, actual: str, passed: bool):
        self.results_log.append(
            {
                "Test_ID": test_id,
                "Scenario": scenario,
                "Expected": expected,
                "Actual": actual,
                "Status": "PASS" if passed else "FAIL",
            }
        )

    # ---------------------------------------------------------
    # NHÓM 1: KÝ VÀ XÁC MINH HỢP LỆ & ĐỐI CHIẾU TEST VECTOR
    # ---------------------------------------------------------
    def test_01_valid_sign_and_verify_file(self):
        """TC01: Ký và xác minh tệp văn bản hợp lệ."""
        data = self.sample_file.read_bytes()
        signature = sign_data(self.private_key, data)
        is_valid = verify_data(self.public_key, data, signature)

        self.log_result(
            "TC01",
            "Ký và xác minh tệp văn bản hợp lệ",
            "True",
            str(is_valid),
            is_valid is True,
        )
        self.assertTrue(is_valid, "Chữ ký hợp lệ phải xác minh thành công.")

    def test_02_rfc6979_reference_vector(self):
        """TC02: Đối chiếu xác minh chữ ký chuẩn RFC 6979 (P-256 / SHA-256)."""
        vec = self.vectors["ecdsa_rfc6979_p256_sha256"]
        qx = int(vec["public_key_qx_hex"], 16)
        qy = int(vec["public_key_qy_hex"], 16)
        r = int(vec["expected_r_hex"], 16)
        s = int(vec["expected_s_hex"], 16)
        msg = vec["message"].encode("utf-8")

        pub_numbers = ec.EllipticCurvePublicNumbers(qx, qy, ec.SECP256R1())
        ref_pub_key = pub_numbers.public_key()
        der_sig = utils.encode_dss_signature(r, s)

        is_valid = verify_data(ref_pub_key, msg, der_sig)
        self.log_result(
            "TC02",
            "Đối chiếu Test Vector chuẩn RFC 6979",
            "True",
            str(is_valid),
            is_valid is True,
        )
        self.assertTrue(is_valid, "Chữ ký từ test vector RFC 6979 phải hợp lệ.")

    # ---------------------------------------------------------
    # NHÓM 2: SỬA TỆP SAU KHI KÝ (TAMPERING)
    # ---------------------------------------------------------
    def test_03_tampered_file_content(self):
        """TC03: Sửa đổi nội dung tệp (thêm 1 ký tự) sau khi ký -> Xác minh thất bại."""
        original_data = self.sample_file.read_bytes()
        signature = sign_data(self.private_key, original_data)

        tampered_data = original_data + b" "
        is_valid = verify_data(self.public_key, tampered_data, signature)

        self.log_result(
            "TC03",
            "Sửa nội dung tệp sau khi ký (thêm 1 byte)",
            "False",
            str(is_valid),
            is_valid is False,
        )
        self.assertFalse(is_valid, "Tệp bị chỉnh sửa phải bị từ chối.")

    # ---------------------------------------------------------
    # NHÓM 3: ĐỔI KHÓA CÔNG KHAI (WRONG PUBLIC KEY)
    # ---------------------------------------------------------
    def test_04_wrong_public_key(self):
        """TC04: Dùng khóa công khai khác để xác minh chữ ký -> Xác minh thất bại."""
        data = self.sample_file.read_bytes()
        signature = sign_data(self.private_key, data)

        is_valid = verify_data(self.other_public_key, data, signature)

        self.log_result(
            "TC04",
            "Xác minh bằng khóa công khai sai (đổi khóa)",
            "False",
            str(is_valid),
            is_valid is False,
        )
        self.assertFalse(is_valid, "Khóa công khai không khớp phải trả về False.")

    # ---------------------------------------------------------
    # NHÓM 4: TRÙNG NONCE & KHÔI PHỤC KHÓA BÍ MẬT
    # ---------------------------------------------------------
    def test_05_nonce_reuse_key_recovery(self):
        """TC05: Mô phỏng trùng nonce k -> Khôi phục chính xác khóa bí mật d."""
        vec = self.vectors["nonce_reuse_attack_vector"]
        n = int(vec["curve_order_n_hex"], 16)
        d_real = int(vec["secret_private_key_d_hex"], 16)
        k = int(vec["reused_nonce_k_hex"], 16)

        # Tính điểm R = k * G trên đường cong SECP256R1 để lấy tọa độ x làm r
        k_priv = ec.derive_private_key(k, ec.SECP256R1())
        r = k_priv.public_key().public_numbers().x % n

        # Băm 2 thông điệp khác nhau (SHA-256)
        digest1 = hashes.Hash(hashes.SHA256())
        digest1.update(vec["message_1"].encode("utf-8"))
        z1 = int.from_bytes(digest1.finalize(), "big")

        digest2 = hashes.Hash(hashes.SHA256())
        digest2.update(vec["message_2"].encode("utf-8"))
        z2 = int.from_bytes(digest2.finalize(), "big")

        # Tạo 2 chữ ký (r, s1) và (r, s2) dùng chung nonce k
        k_inv = pow(k, -1, n)
        s1 = (k_inv * (z1 + r * d_real)) % n
        s2 = (k_inv * (z2 + r * d_real)) % n

        # Tấn công khôi phục khóa bí mật d
        d_recovered = recover_private_key_from_reused_nonce(z1, z2, r, s1, s2, n)

        matched = d_recovered == d_real
        self.log_result(
            "TC05",
            "Trùng nonce k -> Khôi phục khóa bí mật d",
            hex(d_real)[:18] + "...",
            hex(d_recovered)[:18] + "...",
            matched,
        )
        self.assertEqual(d_recovered, d_real, "Khóa bí mật khôi phục phải khớp 100%.")

    # ---------------------------------------------------------
    # NHÓM 5: ĐẦU VÀO BIÊN VÀ ĐẦU VÀO LỖI (BOUNDARY / INVALID)
    # ---------------------------------------------------------
    def test_06_empty_file_boundary(self):
        """TC06: Kiểm thử biên với tệp rỗng (0 byte)."""
        empty_data = b""
        signature = sign_data(self.private_key, empty_data)
        is_valid = verify_data(self.public_key, empty_data, signature)

        self.log_result(
            "TC06",
            "Đầu vào biên: Tệp rỗng (0 byte)",
            "True",
            str(is_valid),
            is_valid is True,
        )
        self.assertTrue(is_valid, "Hệ thống phải xử lý được tệp rỗng 0 byte.")

    def test_07_large_file_boundary(self):
        """TC07: Kiểm thử biên với tệp kích thước lớn (5 MB)."""
        large_data = os.urandom(5 * 1024 * 1024)
        signature = sign_data(self.private_key, large_data)
        is_valid = verify_data(self.public_key, large_data, signature)

        self.log_result(
            "TC07",
            "Đầu vào biên: Tệp lớn (5 MB)",
            "True",
            str(is_valid),
            is_valid is True,
        )
        self.assertTrue(is_valid, "Hệ thống phải ký/xác minh được tệp lớn 5 MB.")

    def test_08_corrupted_signature_and_malformed_inputs(self):
        """TC08: Đầu vào lỗi (chữ ký hỏng, rỗng, sai kiểu dữ liệu) không gây crash."""
        data = b"Test data"
        valid_sig = bytearray(sign_data(self.private_key, data))
        valid_sig[-1] ^= 0xFF  # Lật bit byte cuối của chữ ký

        res_corrupted = verify_data(self.public_key, data, bytes(valid_sig))
        res_empty_sig = verify_data(self.public_key, data, b"")
        res_none_data = verify_data(self.public_key, None, bytes(valid_sig))

        all_rejected = (not res_corrupted) and (not res_empty_sig) and (not res_none_data)
        self.log_result(
            "TC08",
            "Đầu vào lỗi: Chữ ký hỏng / rỗng / None",
            "False (Không crash)",
            f"{res_corrupted}/{res_empty_sig}/{res_none_data}",
            all_rejected,
        )
        self.assertTrue(all_rejected, "Tất cả đầu vào lỗi phải trả về False an toàn.")

    def test_09_missing_input_file_safe_error(self):
        """TC09: Tệp không tồn tại phải báo InputError có kiểm soát."""
        missing_path = Path(self.temp_dir.name) / "khong_ton_tai.txt"
        raised = False
        try:
            app_main.read_bytes(str(missing_path), "tệp đầu vào")
        except app_main.InputError:
            raised = True

        self.log_result(
            "TC09",
            "Đầu vào lỗi: Tệp không tồn tại",
            "InputError (không crash)",
            "InputError" if raised else "Không phát sinh lỗi",
            raised,
        )
        self.assertTrue(raised, "Tệp không tồn tại phải bị từ chối an toàn.")

    def test_10_invalid_public_pem_safe_error(self):
        """TC10: Khóa công khai không phải PEM phải bị từ chối an toàn."""
        invalid_key = Path(self.temp_dir.name) / "invalid_public.pem"
        invalid_key.write_text("day khong phai khoa PEM", encoding="utf-8")
        raised = False
        try:
            app_main.load_public_key(str(invalid_key))
        except app_main.InputError:
            raised = True

        self.log_result(
            "TC10",
            "Đầu vào lỗi: Khóa công khai PEM không hợp lệ",
            "InputError (không crash)",
            "InputError" if raised else "Không phát sinh lỗi",
            raised,
        )
        self.assertTrue(raised, "PEM không hợp lệ phải bị từ chối an toàn.")

    def test_11_distinct_nonce_prevents_reuse_detection(self):
        """TC11: Hai nonce CSPRNG riêng phải không bị nhận diện là trùng nonce."""
        private_key, public_key = nonce_demo.generate_keypair(nonce_demo.SECP256R1)
        signature_1 = nonce_demo.sign_ecdsa(
            "Thong diep phong thu 1", private_key, nonce_demo.SECP256R1
        )
        signature_2 = nonce_demo.sign_ecdsa(
            "Thong diep phong thu 2", private_key, nonce_demo.SECP256R1
        )
        while signature_2.r == signature_1.r:
            signature_2 = nonce_demo.sign_ecdsa(
                "Thong diep phong thu 2", private_key, nonce_demo.SECP256R1
            )

        duplicates = nonce_demo.detect_nonce_reuse([signature_1, signature_2])
        both_valid = nonce_demo.verify_ecdsa(
            "Thong diep phong thu 1", signature_1, public_key, nonce_demo.SECP256R1
        ) and nonce_demo.verify_ecdsa(
            "Thong diep phong thu 2", signature_2, public_key, nonce_demo.SECP256R1
        )
        defended = both_valid and duplicates == []

        self.log_result(
            "TC11",
            "Sau phòng thủ: Mỗi chữ ký dùng nonce CSPRNG riêng",
            "Hai chữ ký hợp lệ, không phát hiện trùng nonce",
            f"valid={both_valid}, duplicates={duplicates}",
            defended,
        )
        self.assertTrue(defended, "Nonce riêng phải chặn điều kiện của tấn công tái dùng.")

    def test_12_nist_sha256_known_answer(self):
        """TC12: Đối chiếu SHA-256('abc') theo NIST FIPS 180-4."""
        expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        actual = hashlib.sha256(b"abc").hexdigest()
        matched = actual == expected
        self.log_result(
            "TC12",
            "Vector chuẩn NIST SHA-256 cho chuỗi 'abc'",
            expected,
            actual,
            matched,
        )
        self.assertEqual(actual, expected)

    def test_13_file_over_configured_limit(self):
        """TC13: Tệp vượt giới hạn cấu hình phải bị từ chối."""
        oversized = Path(self.temp_dir.name) / "oversized.bin"
        oversized.write_bytes(b"1234")
        old_limit = app_main.MAX_FILE_SIZE
        app_main.MAX_FILE_SIZE = 3
        raised = False
        try:
            app_main.read_bytes(str(oversized), "tệp quá lớn")
        except app_main.InputError:
            raised = True
        finally:
            app_main.MAX_FILE_SIZE = old_limit

        self.log_result(
            "TC13",
            "Đầu vào biên: Tệp vượt giới hạn kích thước",
            "InputError",
            "InputError" if raised else "Không phát sinh lỗi",
            raised,
        )
        self.assertTrue(raised, "Tệp vượt giới hạn phải bị từ chối.")


if __name__ == "__main__":
    unittest.main(verbosity=2)
