#!/usr/bin/env python3
"""DT11 - Công cụ ký và xác minh tệp bằng ECDSA (P-256, SHA-256).
author  : "lê thị thùy trâm"
Dùng thư viện `cryptography`, không tự cài đặt thuật toán.

Cách dùng:
    python main.py                      (không tham số: hiện menu tương tác)
    python main.py keygen [--out-dir data/demo_keys]
    python main.py sign   --key data/demo_keys/private.pem --file data/sample.txt [--sig data/sample.txt.sig]
    python main.py verify --pub data/demo_keys/public.pem  --file data/sample.txt [--sig data/sample.txt.sig]
    python main.py nonce-reuse [--curve secp256r1|secp256k1] [--log evidence/nonce_recovery_log.txt]

Mã thoát: 0 = thành công / chữ ký hợp lệ, 1 = chữ ký KHÔNG hợp lệ, 2 = lỗi đầu vào.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from types import SimpleNamespace

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    _CRYPTOGRAPHY_AVAILABLE = True
except ModuleNotFoundError:
    InvalidSignature = Exception
    hashes = serialization = ec = None
    _CRYPTOGRAPHY_AVAILABLE = False

EXIT_OK, EXIT_INVALID, EXIT_ERROR = 0, 1, 2

# Thư mục gốc dự án: nếu main.py nằm trong src/ thì lấy thư mục cha, ngược lại lấy chính thư mục chứa nó.
_HERE = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(_HERE) if os.path.basename(_HERE).lower() == "src" else _HERE
DEFAULT_KEY_DIR = os.path.join(BASE_DIR, "data", "demo_keys")
DEFAULT_PRIV = os.path.join(DEFAULT_KEY_DIR, "private.pem")
DEFAULT_PUB = os.path.join(DEFAULT_KEY_DIR, "public.pem")
DEFAULT_SAMPLE = os.path.join(BASE_DIR, "data", "demo_keys", "sample_doc.txt")
DEFAULT_RECOVERY_LOG = os.path.join(BASE_DIR, "evidence", "nonce_recovery_log.txt")
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB

if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import nonce_recovery  # noqa: E402


class InputError(Exception):
    """Lỗi đầu vào (thiếu tệp, khóa sai định dạng, ...)."""


def _require_cryptography() -> None:
    if not _CRYPTOGRAPHY_AVAILABLE:
        raise InputError(
            "Thiếu thư viện 'cryptography' cho chức năng keygen/sign/verify. "
            "Cài đặt bằng: pip install cryptography"
        )


# ---------- Đọc / ghi tệp an toàn ----------
def read_bytes(path: str, label: str) -> bytes:
    if not path:
        raise InputError(f"Chưa cung cấp đường dẫn {label}.")
    if not os.path.exists(path):
        raise InputError(f"Không tìm thấy {label}: {path}")
    if not os.path.isfile(path):
        raise InputError(f"{label} không phải là tệp: {path}")
    if os.path.getsize(path) > MAX_FILE_SIZE:
        raise InputError(f"{label} quá lớn (> 100 MB): {path}")
    try:
        with open(path, "rb") as f:
            return f.read()
    except PermissionError:
        raise InputError(f"Không có quyền đọc {label}: {path}")
    except OSError as e:
        raise InputError(f"Không đọc được {label} ({path}): {e}")


def write_bytes(path: str, data: bytes, label: str) -> None:
    folder = os.path.dirname(path)
    try:
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
    except OSError as e:
        raise InputError(f"Không ghi được {label} ({path}): {e}")


# ---------- Nạp khóa ----------
def load_private_key(path: str) -> ec.EllipticCurvePrivateKey:
    _require_cryptography()
    data = read_bytes(path, "khóa bí mật")
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError) as e:
        raise InputError(f"Khóa bí mật không hợp lệ hoặc có mật khẩu ({path}): {e}")
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise InputError("Khóa bí mật không phải khóa ECDSA.")
    return key


def load_public_key(path: str) -> ec.EllipticCurvePublicKey:
    _require_cryptography()
    data = read_bytes(path, "khóa công khai")
    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, TypeError) as e:
        raise InputError(f"Khóa công khai không hợp lệ ({path}): {e}")
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise InputError("Khóa công khai không phải khóa ECDSA.")
    return key


# ---------- Các lệnh ----------
def cmd_keygen(args) -> int:
    _require_cryptography()
    key = ec.generate_private_key(ec.SECP256R1())
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path = os.path.join(args.out_dir, "private.pem")
    pub_path = os.path.join(args.out_dir, "public.pem")
    write_bytes(priv_path, priv, "khóa bí mật")
    write_bytes(pub_path, pub, "khóa công khai")
    print(f"[OK] Đã tạo cặp khóa ECDSA P-256:\n  - {priv_path}\n  - {pub_path}")
    print("[!] Khóa chỉ dùng để demo, không dùng cho mục đích thật.")
    return EXIT_OK


def cmd_sign(args) -> int:
    key = load_private_key(args.key)
    message = read_bytes(args.file, "tệp cần ký")
    signature = key.sign(message, ec.ECDSA(hashes.SHA256()))  # DER-encoded (r, s)
    sig_path = args.sig or args.file + ".sig"
    write_bytes(sig_path, signature, "tệp chữ ký")
    print(f"[OK] Đã ký {args.file} -> {sig_path} ({len(signature)} byte)")
    return EXIT_OK


def cmd_verify(args) -> int:
    pub = load_public_key(args.pub)
    message = read_bytes(args.file, "tệp cần xác minh")
    sig_path = args.sig or args.file + ".sig"
    signature = read_bytes(sig_path, "tệp chữ ký")
    try:
        pub.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        print("[FAIL] Chữ ký KHÔNG hợp lệ (tệp bị sửa, sai khóa công khai hoặc sai chữ ký).")
        return EXIT_INVALID
    print("[OK] Chữ ký HỢP LỆ.")
    return EXIT_OK


def cmd_nonce_reuse(args) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    log_path = None if getattr(args, "no_log", False) else (args.log or DEFAULT_RECOVERY_LOG)
    try:
        result = nonce_recovery.run_nonce_reuse_demo(
            curve_name=args.curve,
            msg1=args.msg1,
            msg2=args.msg2,
            msg_forge=args.msg_forge,
            log_path=log_path,
        )
    except ValueError as e:
        raise InputError(str(e)) from e

    print(result["report"])
    if log_path is not None:
        print(f"\n[OK] Đã lưu log & lời giải toán học tại: {log_path}")

    ok = (
        result["valid1"]
        and result["valid2"]
        and result["k_matched"]
        and result["d_matched"]
        and result["forged_valid"]
    )
    return EXIT_OK if ok else EXIT_INVALID


def cmd_test_cases() -> int:
    test_path = os.path.join(BASE_DIR, "tests", "test_cases.py")
    print("\n=== Chạy bộ kiểm thử ===")
    try:
        result = subprocess.run(
            [sys.executable, test_path],
            cwd=BASE_DIR,
            check=False,
        )
    except OSError as e:
        print(f"[LỖI] Không chạy được bộ kiểm thử: {e}")
        return EXIT_ERROR
    return result.returncode


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="main.py", description="Ký và xác minh tệp bằng ECDSA (P-256, SHA-256)."
    )
    sub = p.add_subparsers(dest="command", required=True)

    k = sub.add_parser("keygen", help="Tạo cặp khóa demo")
    k.add_argument("--out-dir", default=DEFAULT_KEY_DIR)
    k.set_defaults(func=cmd_keygen)

    s = sub.add_parser("sign", help="Ký một tệp")
    s.add_argument("--key", required=True, help="Khóa bí mật (.pem)")
    s.add_argument("--file", required=True, help="Tệp cần ký")
    s.add_argument("--sig", help="Tệp chữ ký đầu ra (mặc định: <file>.sig)")
    s.set_defaults(func=cmd_sign)

    v = sub.add_parser("verify", help="Xác minh chữ ký của một tệp")
    v.add_argument("--pub", required=True, help="Khóa công khai (.pem)")
    v.add_argument("--file", required=True, help="Tệp cần xác minh")
    v.add_argument("--sig", help="Tệp chữ ký (mặc định: <file>.sig)")
    v.set_defaults(func=cmd_verify)

    nr = sub.add_parser(
        "nonce-reuse",
        help="Mô phỏng tái dùng nonce & khôi phục khóa bí mật ECDSA",
    )
    nr.add_argument("--curve", default="secp256r1", choices=["secp256r1", "secp256k1"])
    nr.add_argument(
        "--msg1",
        default="Giao dich #001: Chuyen 1.000.000 VND tu tai khoan A sang B",
    )
    nr.add_argument(
        "--msg2",
        default="Giao dich #002: Chuyen 5.000.000 VND tu tai khoan A sang C",
    )
    nr.add_argument(
        "--msg-forge",
        default="Giao dich GIA MAO #003: Chuyen 999.000.000 VND cho ke tan cong",
    )
    nr.add_argument("--log", default=DEFAULT_RECOVERY_LOG, help="Tệp lưu log lời giải")
    nr.add_argument("--no-log", action="store_true", help="Không ghi tệp log")
    nr.set_defaults(func=cmd_nonce_reuse)
    return p


def ask(prompt: str, default: str) -> str:
    value = input(f"{prompt} [{default}]: ").strip().strip('"')
    return value or default


def interactive_menu() -> int:
    """Menu dùng khi chạy `python main.py` mà không có tham số."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print("=== DT11 - Ký và xác minh tệp bằng ECDSA (P-256, SHA-256) ===")
    last = EXIT_OK
    while True:
        print(
            "\n1. Tạo cặp khóa demo\n"
            "2. Ký tệp\n"
            "3. Xác minh chữ ký\n"
            "4. Mô phỏng tái dùng nonce & khôi phục khóa bí mật\n"
            "5. Chạy bộ kiểm thử\n"
            "0. Thoát"
        )
        try:
            choice = input("Chọn: ").strip()
            if choice == "1":
                last = cmd_keygen(SimpleNamespace(out_dir=ask("Thư mục lưu khóa", DEFAULT_KEY_DIR)))
            elif choice == "2":
                last = cmd_sign(SimpleNamespace(
                    key=ask("Khóa bí mật", DEFAULT_PRIV),
                    file=ask("Tệp cần ký", DEFAULT_SAMPLE),
                    sig=None))
            elif choice == "3":
                last = cmd_verify(SimpleNamespace(
                    pub=ask("Khóa công khai", DEFAULT_PUB),
                    file=ask("Tệp cần xác minh", DEFAULT_SAMPLE),
                    sig=None))
            elif choice == "4":
                last = cmd_nonce_reuse(SimpleNamespace(
                    curve=ask("Đường cong (secp256r1 / secp256k1)", "secp256r1"),
                    msg1=ask("Thông điệp 1", "Giao dich #001: Chuyen 1.000.000 VND tu tai khoan A sang B"),
                    msg2=ask("Thông điệp 2", "Giao dich #002: Chuyen 5.000.000 VND tu tai khoan A sang C"),
                    msg_forge="Giao dich GIA MAO #003: Chuyen 999.000.000 VND cho ke tan cong",
                    log=DEFAULT_RECOVERY_LOG,
                    no_log=False,
                ))
            elif choice == "5":
                last = cmd_test_cases()
            elif choice == "0":
                return last
            else:
                print("[LỖI] Lựa chọn không hợp lệ.")
        except InputError as e:
            print(f"[LỖI] {e}")
            last = EXIT_ERROR
        except (EOFError, KeyboardInterrupt):
            print()
            return last


def main(argv=None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        return interactive_menu()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except InputError as e:
        print(f"[LỖI] {e}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\n[LỖI] Đã hủy.", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())

