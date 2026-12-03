"""
Mô-đun mô phỏng ký ECDSA khi tái dùng nonce (k) và khôi phục khóa bí mật (d)
từ hai chữ ký dùng chung một giá trị nonce.

Thuộc phạm vi bài tập lớn Nhóm 5 (DT11) - An toàn thông tin.
Cài đặt thuần Python (standard library) để kiểm soát trực tiếp tham số nonce k,
đồng thời hỗ trợ trình bày lời giải toán học chi tiết từng bước.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import math
from pathlib import Path
import secrets
import sys
from typing import Dict, List, Optional, Sequence, Tuple, Union


Point = Optional[Tuple[int, int]]  # None biểu diễn điểm vô cực O (point at infinity)


@dataclass(frozen=True)
class EllipticCurve:
    """Biểu diễn đường cong elliptic dạng Weierstrass rút gọn: y^2 = x^3 + a*x + b (mod p)."""

    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int
    h: int = 1

    @property
    def G(self) -> Tuple[int, int]:
        return (self.gx, self.gy)

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()


# Tham số chuẩn NIST P-256 (secp256r1 / prime256v1) theo FIPS 186-4 / SEC 2
SECP256R1 = EllipticCurve(
    name="secp256r1",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1,
)

# Tham số chuẩn secp256k1 theo SEC 2 (được dùng trong Bitcoin/Ethereum)
SECP256K1 = EllipticCurve(
    name="secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0x0000000000000000000000000000000000000000000000000000000000000000,
    b=0x0000000000000000000000000000000000000000000000000000000000000007,
    gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    h=1,
)

CURVES: Dict[str, EllipticCurve] = {
    "secp256r1": SECP256R1,
    "p-256": SECP256R1,
    "prime256v1": SECP256R1,
    "secp256k1": SECP256K1,
}


@dataclass(frozen=True)
class ECDSASignature:
    """Chữ ký ECDSA gồm cặp (r, s) cùng giá trị băm thông điệp z."""

    r: int
    s: int
    z: int
    curve_name: str = "secp256r1"
    message_preview: str = ""


@dataclass(frozen=True)
class RecoveryResult:
    """Kết quả khôi phục nonce k và khóa bí mật d cùng lời giải toán học."""

    curve_name: str
    r: int
    s1: int
    s2: int
    z1: int
    z2: int
    recovered_k: int
    recovered_d: int
    derived_public_key: Tuple[int, int]
    verified_against_public_key: Optional[bool]
    negated_s2_used: bool
    math_report: str


def get_curve(name: str) -> EllipticCurve:
    """Lấy đối tượng EllipticCurve theo tên chuẩn."""
    key = name.strip().lower()
    if key not in CURVES:
        supported = ", ".join(sorted({"secp256r1", "secp256k1"}))
        raise ValueError(f"Không hỗ trợ đường cong '{name}'. Hỗ trợ: {supported}.")
    return CURVES[key]


def mod_inverse(value: int, modulus: int) -> int:
    """Tính nghịch đảo modulo: value^(-1) mod modulus."""
    if modulus <= 1:
        raise ValueError("Modulus phải lớn hơn 1.")
    reduced = value % modulus
    if reduced == 0 or math.gcd(reduced, modulus) != 1:
        raise ValueError(
            f"Không tồn tại nghịch đảo modulo cho {reduced} theo mod {modulus} (gcd != 1)."
        )
    return pow(reduced, -1, modulus)


def is_on_curve(point: Point, curve: EllipticCurve) -> bool:
    """Kiểm tra điểm có nằm trên đường cong elliptic (hoặc là điểm vô cực) hay không."""
    if point is None:
        return True
    x, y = point
    if not (0 <= x < curve.p and 0 <= y < curve.p):
        return False
    lhs = (y * y) % curve.p
    rhs = (pow(x, 3, curve.p) + curve.a * x + curve.b) % curve.p
    return lhs == rhs


def point_neg(point: Point, curve: EllipticCurve) -> Point:
    """Tính điểm đối -P = (x, -y mod p)."""
    if point is None:
        return None
    x, y = point
    return (x, (-y) % curve.p)


def point_add(p1: Point, p2: Point, curve: EllipticCurve) -> Point:
    """Cộng hai điểm trên đường cong elliptic."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2:
        if (y1 + y2) % curve.p == 0:
            return None
        # Nhân đôi điểm: P == Q
        numerator = (3 * x1 * x1 + curve.a) % curve.p
        denominator = (2 * y1) % curve.p
    else:
        numerator = (y2 - y1) % curve.p
        denominator = (x2 - x1) % curve.p

    lam = (numerator * mod_inverse(denominator, curve.p)) % curve.p
    x3 = (lam * lam - x1 - x2) % curve.p
    y3 = (lam * (x1 - x3) - y1) % curve.p
    return (x3, y3)


def scalar_mult(k: int, point: Point, curve: EllipticCurve) -> Point:
    """Nhân vô hướng k * P bằng thuật toán double-and-add."""
    if point is None or k % curve.n == 0:
        return None
    if k < 0:
        return scalar_mult(-k, point_neg(point, curve), curve)

    result: Point = None
    addend: Point = point
    scalar = k

    while scalar > 0:
        if scalar & 1:
            result = point_add(result, addend, curve)
        addend = point_add(addend, addend, curve)
        scalar >>= 1
    return result


def hash_message_to_int(
    message: Union[bytes, str],
    curve: EllipticCurve = SECP256R1,
    hash_alg: str = "sha256",
) -> int:
    """
    Băm thông điệp và chuyển đổi sang số nguyên z theo FIPS 186-4 / SEC 1.
    Nếu độ dài bit của hàm băm lớn hơn bậc n, lấy |n|_bits bit cao nhất.
    """
    data = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    digest = hashlib.new(hash_alg, data).digest()
    digest_bits = len(digest) * 8
    z = int.from_bytes(digest, "big")
    if digest_bits > curve.bit_length:
        z >>= digest_bits - curve.bit_length
    return z


def generate_keypair(curve: EllipticCurve = SECP256R1) -> Tuple[int, Tuple[int, int]]:
    """Sinh cặp khóa ECDSA ngẫu nhiên (d, Q = d * G) để phục vụ mô phỏng."""
    d = secrets.randbelow(curve.n - 1) + 1
    q = scalar_mult(d, curve.G, curve)
    if q is None or not is_on_curve(q, curve):
        raise RuntimeError("Không thể sinh điểm khóa công khai hợp lệ.")
    return d, q


def _preview_message(message: Union[bytes, str], limit: int = 80) -> str:
    if isinstance(message, bytes):
        try:
            text = message.decode("utf-8")
        except UnicodeDecodeError:
            text = f"<bytes:{message.hex()[:40]}>"
    else:
        text = message
    clean = text.replace("\r", " ").replace("\n", " ")
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


def sign_with_nonce(
    message: Union[bytes, str],
    private_key_d: int,
    nonce_k: int,
    curve: EllipticCurve = SECP256R1,
    hash_alg: str = "sha256",
) -> ECDSASignature:
    """
    Ký ECDSA với nonce k chỉ định trước (dùng để mô phỏng lỗi tái dùng nonce).

    Công thức ECDSA:
      - R = k * G = (x_R, y_R), r = x_R mod n (yêu cầu r != 0)
      - z = H(m)
      - s = k^(-1) * (z + r * d) mod n (yêu cầu s != 0)
    """
    if not (1 <= private_key_d < curve.n):
        raise ValueError("Khóa bí mật d phải nằm trong khoảng [1, n - 1].")
    if not (1 <= nonce_k < curve.n):
        raise ValueError("Nonce k phải nằm trong khoảng [1, n - 1].")

    point_r = scalar_mult(nonce_k, curve.G, curve)
    if point_r is None:
        raise ValueError("k * G cho ra điểm vô cực; hãy chọn nonce k khác.")

    r = point_r[0] % curve.n
    if r == 0:
        raise ValueError("Giá trị r = 0 không hợp lệ; hãy chọn nonce k khác.")

    z = hash_message_to_int(message, curve=curve, hash_alg=hash_alg)
    k_inv = mod_inverse(nonce_k, curve.n)
    s = (k_inv * (z + r * private_key_d)) % curve.n
    if s == 0:
        raise ValueError("Giá trị s = 0 không hợp lệ; hãy chọn nonce k khác.")

    return ECDSASignature(
        r=r,
        s=s,
        z=z,
        curve_name=curve.name,
        message_preview=_preview_message(message),
    )


def sign_ecdsa(
    message: Union[bytes, str],
    private_key_d: int,
    curve: EllipticCurve = SECP256R1,
    hash_alg: str = "sha256",
) -> ECDSASignature:
    """Ký ECDSA an toàn với nonce ngẫu nhiên mới từ CSPRNG (secrets)."""
    while True:
        k = secrets.randbelow(curve.n - 1) + 1
        try:
            return sign_with_nonce(
                message=message,
                private_key_d=private_key_d,
                nonce_k=k,
                curve=curve,
                hash_alg=hash_alg,
            )
        except ValueError:
            continue


def verify_ecdsa(
    message: Union[bytes, str],
    signature: Union[ECDSASignature, Tuple[int, int]],
    public_key_q: Tuple[int, int],
    curve: EllipticCurve = SECP256R1,
    hash_alg: str = "sha256",
) -> bool:
    """Xác minh chữ ký ECDSA đối với thông điệp và khóa công khai Q."""
    if public_key_q is None or not is_on_curve(public_key_q, curve):
        return False
    # Kiểm tra n * Q == O khi cofactor != 1 (với h = 1 thì on_curve là đủ, giữ để tổng quát)
    if curve.h != 1 and scalar_mult(curve.n, public_key_q, curve) is not None:
        return False

    if isinstance(signature, ECDSASignature):
        r, s = signature.r, signature.s
    else:
        r, s = signature

    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False

    z = hash_message_to_int(message, curve=curve, hash_alg=hash_alg)
    w = mod_inverse(s, curve.n)
    u1 = (z * w) % curve.n
    u2 = (r * w) % curve.n

    point = point_add(
        scalar_mult(u1, curve.G, curve),
        scalar_mult(u2, public_key_q, curve),
        curve,
    )
    if point is None:
        return False
    return (point[0] % curve.n) == r


def detect_nonce_reuse(signatures: Sequence[ECDSASignature]) -> List[Tuple[int, int]]:
    """
    Phát hiện các cặp chỉ số chữ ký có dấu hiệu tái dùng nonce (cùng r nhưng khác z).
    """
    pairs: List[Tuple[int, int]] = []
    by_r: Dict[int, List[int]] = {}
    for idx, sig in enumerate(signatures):
        by_r.setdefault(sig.r, []).append(idx)

    for indices in by_r.values():
        if len(indices) < 2:
            continue
        for i in range(len(indices)):
            for j in range(i + 1, len(indices)):
                idx1, idx2 = indices[i], indices[j]
                if signatures[idx1].z != signatures[idx2].z:
                    pairs.append((idx1, idx2))
    return pairs


def _solve_k_and_d(
    r: int,
    s1: int,
    s2: int,
    z1: int,
    z2: int,
    n: int,
) -> Tuple[int, int, int]:
    """
    Giải hệ phương trình đồng dư tuyến tính:
      s1 ≡ k^(-1) * (z1 + r * d) (mod n)
      s2 ≡ k^(-1) * (z2 + r * d) (mod n)
    Trả về (k, d_from_sig1, d_from_sig2).
    """
    delta_z = (z1 - z2) % n
    delta_s = (s1 - s2) % n
    if delta_s == 0:
        raise ValueError("Hiệu (s1 - s2) mod n bằng 0, không thể nghịch đảo.")

    k = (delta_z * mod_inverse(delta_s, n)) % n
    if k == 0:
        raise ValueError("Nonce khôi phục k = 0 không hợp lệ.")

    r_inv = mod_inverse(r, n)
    d1 = (r_inv * (s1 * k - z1)) % n
    d2 = (r_inv * (s2 * k - z2)) % n
    if d1 != d2 or d1 == 0:
        raise ValueError("Khóa bí mật khôi phục không nhất quán hoặc bằng 0.")
    return k, d1, d2


def format_math_report(
    curve: EllipticCurve,
    r: int,
    s1: int,
    s2: int,
    z1: int,
    z2: int,
    k: int,
    d: int,
    derived_q: Tuple[int, int],
    verified_against_q: Optional[bool],
    negated_s2_used: bool = False,
    msg1_preview: str = "",
    msg2_preview: str = "",
) -> str:
    """Tạo lời giải toán học chi tiết cho quá trình khôi phục nonce và khóa bí mật."""
    effective_s2 = (-s2) % curve.n if negated_s2_used else s2
    delta_z = (z1 - z2) % curve.n
    delta_s = (s1 - effective_s2) % curve.n
    delta_s_inv = mod_inverse(delta_s, curve.n)
    r_inv = mod_inverse(r, curve.n)

    lines = [
        "=" * 78,
        "LOI GIAI TOAN HOC: KHOI PHUC NONCE (k) VA KHOA BI MAT (d) TU ECDSA REUSED NONCE",
        "=" * 78,
        f"Duong cong (Curve) : {curve.name}",
        f"Bac nhom sinh (n)  : 0x{curve.n:064x}",
        f"                   = {curve.n}",
        "",
        "[1] Du lieu dau vao tu hai chu ky co cung gia tri r:",
    ]
    if msg1_preview:
        lines.append(f"  - Thong diep m1  : {msg1_preview}")
    if msg2_preview:
        lines.append(f"  - Thong diep m2  : {msg2_preview}")
    lines.extend(
        [
            f"  - r  = x(k*G) mod n = 0x{r:064x}",
            f"  - z1 = H(m1)        = 0x{z1:064x}",
            f"  - s1                = 0x{s1:064x}",
            f"  - z2 = H(m2)        = 0x{z2:064x}",
            f"  - s2                = 0x{s2:064x}",
        ]
    )
    if negated_s2_used:
        lines.append(
            f"  - Ghi chu           : Phat hien s2 o dang chuan hoa/doi dau; dung s2' = -s2 mod n = 0x{effective_s2:064x}"
        )

    lines.extend(
        [
            "",
            "[2] Thiet lap he phuong trinh ECDSA (cung nonce k => cung r):",
            "  Phuong trinh (1): s1 * k ≡ z1 + r * d  (mod n)",
            "  Phuong trinh (2): s2 * k ≡ z2 + r * d  (mod n)",
            "",
            "[3] Buoc 1 - Khu r*d de tim nonce k:",
            "  Lay (1) tru (2) theo modulo n:",
            "    (s1 - s2) * k ≡ (z1 - z2)  (mod n)",
            "    => k ≡ (z1 - z2) * (s1 - s2)^(-1)  (mod n)",
            f"  - (z1 - z2) mod n      = 0x{delta_z:064x}",
            f"  - (s1 - s2) mod n      = 0x{delta_s:064x}",
            f"  - (s1 - s2)^(-1) mod n = 0x{delta_s_inv:064x}",
            f"  => k khoi phuc         = 0x{k:064x}",
            f"                         = {k}",
            "",
            "[4] Buoc 2 - The k vao phuong trinh (1) de tim khoa bi mat d:",
            "  Tu s1 * k ≡ z1 + r * d (mod n):",
            "    r * d ≡ s1 * k - z1  (mod n)",
            "    => d ≡ r^(-1) * (s1 * k - z1)  (mod n)",
            f"  - r^(-1) mod n         = 0x{r_inv:064x}",
            f"  => d khoi phuc         = 0x{d:064x}",
            f"                         = {d}",
            "",
            "[5] Kiem chung lai bang phep toan tren duong cong elliptic:",
            f"  - Q' = d * G = (0x{derived_q[0]:064x},",
            f"                0x{derived_q[1]:064x})",
            f"  - Kiem tra doi chieu khoa cong khai Q: {verified_against_q if verified_against_q is not None else 'Khong cung cap Q dau vao'}",
            "=" * 78,
        ]
    )
    return "\n".join(lines)


def recover_from_reused_nonce(
    sig1: ECDSASignature,
    sig2: ECDSASignature,
    curve: Optional[EllipticCurve] = None,
    public_key_q: Optional[Tuple[int, int]] = None,
) -> RecoveryResult:
    """
    Khôi phục nonce k và khóa bí mật d từ hai chữ ký ECDSA dùng chung nonce.

    Tham số:
      - sig1, sig2: hai đối tượng ECDSASignature có cùng r và khác z.
      - curve: đường cong elliptic (mặc định suy ra từ sig1.curve_name).
      - public_key_q: khóa công khai Q (tùy chọn) để xác thực kết quả d*G == Q,
        đồng thời xử lý trường hợp chữ ký bị chuẩn hóa low-s (-s mod n).
    """
    if curve is None:
        curve = get_curve(sig1.curve_name)

    if sig1.curve_name.lower() != sig2.curve_name.lower():
        raise ValueError("Hai chữ ký không thuộc cùng một đường cong elliptic.")

    if not (1 <= sig1.r < curve.n and 1 <= sig1.s < curve.n and 1 <= sig2.s < curve.n):
        raise ValueError("Tham số r hoặc s nằm ngoài miền hợp lệ [1, n - 1].")

    if sig1.r != sig2.r:
        raise ValueError(
            "Hai chữ ký có giá trị r khác nhau (r1 != r2) => không phải trường hợp tái dùng nonce."
        )

    if sig1.z % curve.n == sig2.z % curve.n:
        raise ValueError(
            "Hai thông điệp có cùng giá trị băm z1 ≡ z2 (mod n), không đủ thông tin độc lập để khôi phục khóa."
        )

    r = sig1.r
    s1 = sig1.s
    s2 = sig2.s
    z1 = sig1.z % curve.n
    z2 = sig2.z % curve.n

    if public_key_q is not None and not is_on_curve(public_key_q, curve):
        raise ValueError("Khóa công khai Q cung cấp không nằm trên đường cong.")

    # Thử trường hợp chuẩn (s1 - s2), và nếu có Q mà không khớp thì thử (s1 + s2) cho trường hợp low-s
    candidates: List[Tuple[int, bool]] = [(s2, False)]
    if ((-s2) % curve.n) != s2:
        candidates.append(((-s2) % curve.n, True))

    last_error: Optional[Exception] = None
    for candidate_s2, used_neg in candidates:
        try:
            k, d, _ = _solve_k_and_d(r, s1, candidate_s2, z1, z2, curve.n)
        except ValueError as exc:
            last_error = exc
            continue

        # Kiểm tra hình học: hoành độ của k*G mod n phải bằng r
        r_point = scalar_mult(k, curve.G, curve)
        if r_point is None or (r_point[0] % curve.n) != r:
            continue

        derived_q = scalar_mult(d, curve.G, curve)
        if derived_q is None:
            continue

        if public_key_q is not None:
            if derived_q == public_key_q:
                report = format_math_report(
                    curve=curve,
                    r=r,
                    s1=s1,
                    s2=s2,
                    z1=z1,
                    z2=z2,
                    k=k,
                    d=d,
                    derived_q=derived_q,
                    verified_against_q=True,
                    negated_s2_used=used_neg,
                    msg1_preview=sig1.message_preview,
                    msg2_preview=sig2.message_preview,
                )
                return RecoveryResult(
                    curve_name=curve.name,
                    r=r,
                    s1=s1,
                    s2=s2,
                    z1=z1,
                    z2=z2,
                    recovered_k=k,
                    recovered_d=d,
                    derived_public_key=derived_q,
                    verified_against_public_key=True,
                    negated_s2_used=used_neg,
                    math_report=report,
                )
        else:
            # Nếu không truyền Q, lấy nghiệm hợp lệ đầu tiên (thường là trường hợp chuẩn không đổi dấu)
            report = format_math_report(
                curve=curve,
                r=r,
                s1=s1,
                s2=s2,
                z1=z1,
                z2=z2,
                k=k,
                d=d,
                derived_q=derived_q,
                verified_against_q=None,
                negated_s2_used=used_neg,
                msg1_preview=sig1.message_preview,
                msg2_preview=sig2.message_preview,
            )
            return RecoveryResult(
                curve_name=curve.name,
                r=r,
                s1=s1,
                s2=s2,
                z1=z1,
                z2=z2,
                recovered_k=k,
                recovered_d=d,
                derived_public_key=derived_q,
                verified_against_public_key=None,
                negated_s2_used=used_neg,
                math_report=report,
            )

    if public_key_q is not None:
        raise ValueError(
            "Không thể khôi phục khóa bí mật khớp với khóa công khai Q (có thể chữ ký không dùng chung nonce hoặc sai khóa công khai)."
        )
    raise ValueError(f"Không thể khôi phục khóa bí mật: {last_error}")


def run_nonce_reuse_demo(
    curve_name: str = "secp256r1",
    msg1: str = "Giao dich #001: Chuyen 1.000.000 VND tu tai khoan A sang B",
    msg2: str = "Giao dich #002: Chuyen 5.000.000 VND tu tai khoan A sang C",
    msg_forge: str = "Giao dich GIA MAO #003: Chuyen 999.000.000 VND cho ke tan cong",
    log_path: Optional[Union[str, Path]] = None,
    fixed_private_d: Optional[int] = None,
    fixed_nonce_k: Optional[int] = None,
) -> Dict[str, object]:
    """
    Chạy mô phỏng hoàn chỉnh:
      1. Sinh cặp khóa (d, Q) hoặc dùng khóa thử nghiệm được truyền vào.
      2. Cố tình ký 2 thông điệp khác nhau bằng CÙNG một nonce k.
      3. Kiểm tra cả 2 chữ ký đều hợp lệ với khóa công khai Q.
      4. Phát hiện r1 == r2 và khôi phục lại nonce k, khóa bí mật d.
      5. Dùng khóa bí mật d vừa khôi phục để giả mạo chữ ký cho thông điệp thứ 3
         và xác minh chữ ký giả mạo thành công bằng khóa công khai Q.
    """
    curve = get_curve(curve_name)

    if fixed_private_d is None:
        d_orig, q_orig = generate_keypair(curve)
    else:
        d_orig = fixed_private_d
        q_orig = scalar_mult(d_orig, curve.G, curve)
        if q_orig is None:
            raise ValueError("Khóa bí mật thử nghiệm không hợp lệ.")

    k_reused = (
        fixed_nonce_k
        if fixed_nonce_k is not None
        else (secrets.randbelow(curve.n - 1) + 1)
    )

    sig1 = sign_with_nonce(msg1, d_orig, k_reused, curve=curve)
    sig2 = sign_with_nonce(msg2, d_orig, k_reused, curve=curve)

    valid1 = verify_ecdsa(msg1, sig1, q_orig, curve=curve)
    valid2 = verify_ecdsa(msg2, sig2, q_orig, curve=curve)
    reused_pairs = detect_nonce_reuse([sig1, sig2])

    recovery = recover_from_reused_nonce(sig1, sig2, curve=curve, public_key_q=q_orig)

    forged_sig = sign_ecdsa(msg_forge, recovery.recovered_d, curve=curve)
    forged_valid = verify_ecdsa(msg_forge, forged_sig, q_orig, curve=curve)

    d_matched = recovery.recovered_d == d_orig
    k_matched = recovery.recovered_k == k_reused

    summary_lines = [
        "MO PHONG TAN CONG TAI DUNG NONCE TRONG ECDSA (REUSED NONCE ATTACK)",
        f"Curve su dung          : {curve.name}",
        f"Khoa bi mat goc (d)    : 0x{d_orig:064x}",
        f"Khoa cong khai Q.x     : 0x{q_orig[0]:064x}",
        f"Khoa cong khai Q.y     : 0x{q_orig[1]:064x}",
        f"Nonce bi tai dung (k)  : 0x{k_reused:064x}",
        "",
        f"Xac minh chu ky 1      : {'HOP LE' if valid1 else 'KHONG HOP LE'}",
        f"Xac minh chu ky 2      : {'HOP LE' if valid2 else 'KHONG HOP LE'}",
        f"Phat hien trung nonce  : {'CO (r1 == r2)' if reused_pairs else 'KHONG'}",
        f"Khop nonce k khoi phuc : {k_matched}",
        f"Khop khoa bi mat d     : {d_matched}",
        "",
        "Chung minh khai thac (gia mao chu ky thu 3 bang khoa d da khoi phuc):",
        f"  - Thong diep gia mao : {msg_forge}",
        f"  - Chu ky gia mao (r) : 0x{forged_sig.r:064x}",
        f"  - Chu ky gia mao (s) : 0x{forged_sig.s:064x}",
        f"  - Xac minh voi Q goc : {'THANH CONG (CHAP NHAN CHU KY GIA MAO)' if forged_valid else 'THAT BAI'}",
        "",
        recovery.math_report,
    ]
    full_report = "\n".join(summary_lines)

    if log_path is not None:
        out_path = Path(log_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(full_report + "\n", encoding="utf-8")

    return {
        "curve": curve.name,
        "original_d": d_orig,
        "public_key": q_orig,
        "reused_k": k_reused,
        "sig1": sig1,
        "sig2": sig2,
        "valid1": valid1,
        "valid2": valid2,
        "reused_pairs": reused_pairs,
        "recovery": recovery,
        "forged_sig": forged_sig,
        "forged_valid": forged_valid,
        "k_matched": k_matched,
        "d_matched": d_matched,
        "report": full_report,
    }


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Mô phỏng tái dùng nonce trong ECDSA và khôi phục khóa bí mật."
    )
    parser.add_argument(
        "--curve",
        default="secp256r1",
        choices=["secp256r1", "secp256k1"],
        help="Đường cong elliptic sử dụng (mặc định: secp256r1).",
    )
    parser.add_argument(
        "--msg1",
        default="Giao dich #001: Chuyen 1.000.000 VND tu tai khoan A sang B",
        help="Thông điệp thứ nhất.",
    )
    parser.add_argument(
        "--msg2",
        default="Giao dich #002: Chuyen 5.000.000 VND tu tai khoan A sang C",
        help="Thông điệp thứ hai.",
    )
    parser.add_argument(
        "--log",
        default="",
        help="Đường dẫn tệp ghi log lời giải toán học (tùy chọn).",
    )
    return parser


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = _build_cli_parser()
    args = parser.parse_args()
    log_path = Path(args.log) if args.log else None
    result = run_nonce_reuse_demo(
        curve_name=args.curve,
        msg1=args.msg1,
        msg2=args.msg2,
        log_path=log_path,
    )
    print(result["report"])


if __name__ == "__main__":
    main()
