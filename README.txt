================================================================================
ĐỀ TÀI ĐT11: CHỮ KÝ SỐ CHO VĂN BẢN VÀ LỖI TÁI DÙNG NONCE TRONG ECDSA
================================================================================

1. MÔ TẢ BÀI TOÁN & MỤC TIÊU
- Chữ ký số đảm bảo tính toàn vẹn (integrity), xác thực nguồn gốc (authenticity)
  và chống chối bỏ (non-repudiation) cho tệp văn bản.
- Công cụ hỗ trợ tạo khóa, ký và xác minh tệp văn bản bằng ECDSA (P-256 /
  secp256r1, hàm băm SHA-256) sử dụng thư viện `cryptography` (không tự cài
  đặt thuật toán ký/xác minh).
- Mô phỏng lỗi tái dùng nonce (nonce reuse) trong ECDSA (hỗ trợ `secp256r1`
  và `secp256k1`), khôi phục khóa bí mật từ hai chữ ký có cùng giá trị nonce k
  trên hai thông điệp khác nhau, đồng thời xuất lời giải toán học chi tiết và
  minh họa ký giả mạo bằng khóa vừa khôi phục.

2. CẤU TRÚC THƯ MỤC DỰ ÁN (THEO GÓI Nhom5_DT11-main)
Nhom5_DT11-main/
├── .gitignore
├── README.txt                    # Hướng dẫn môi trường, cách chạy, input/output & tái hiện
├── requirements.txt              # Danh sách thư viện Python cần cài đặt
├── config/
│   ├── config.py
│   └── settings.json             # Tham số cấu hình đường dẫn & chạy thử
├── data/
│   ├── data.py
│   └── demo_keys/
│       ├── demo_private.pem      # Khóa bí mật thử nghiệm (CHỈ DÙNG ĐỂ DEMO)
│       ├── demo_public.pem       # Khóa công khai thử nghiệm (CHỈ DÙNG ĐỂ DEMO)
│       └── sample_doc.txt        # Văn bản mẫu để ký/xác minh (không chứa dữ liệu thật)
├── evidence/
│   ├── README.txt                # Ghi chú minh chứng
│   ├── evidence.py
│   ├── nonce_recovery_log.txt    # Log kết quả & lời giải toán học khôi phục khóa
│   └── test_results.csv          # Bảng ca kiểm thử & kết quả
├── src/
│   ├── main.py                   # Điểm chạy chính (CLI & menu tương tác)
│   └── nonce_recovery.py         # Mô phỏng tái dùng nonce & khôi phục khóa bí mật
├── tests/
│   ├── test_cases.py             # Kịch bản kiểm thử (sửa tệp, đổi khóa công khai, trùng nonce, biên/lỗi)
│   ├── test_vectors.json         # Bộ test vector đối chiếu (có ghi nguồn chuẩn/thư viện)
│   └── tests.py
└── video_demo.mp4                # Video demo <= 5 phút (hoặc ghi link tại mục 8)

3. MÔI TRƯỜNG & CÀI ĐẶT THƯ VIỆN
- Hệ điều hành đề xuất: Windows 10/11 (x64), Linux (Ubuntu/Debian) hoặc macOS.
- Ngôn ngữ: Python 3.10+ (kiểm tra bằng `python --version` hoặc `python3 --version`).
- Thư viện chính: `cryptography` (bắt buộc cho các lệnh `keygen`, `sign`, `verify`).
- Lưu ý bảo mật:
  + Không ghi cứng (hardcode) khóa bí mật hoặc mật khẩu thật trong mã nguồn/cấu hình.
  + Các khóa trong `data/demo_keys/` chỉ phục vụ mục đích demo học phần.

Các bước cài đặt môi trường từ thư mục gốc `Nhom5_DT11-main/`:
  python -m venv .venv
  # Trên Windows (CMD / PowerShell):
  .venv\Scripts\activate
  # Trên Linux / macOS:
  source .venv/bin/activate

  pip install -r requirements.txt

4. FILE INPUT, OUTPUT & MÃ THOÁT
- Input:
  + `config/settings.json`: cấu hình đường dẫn mặc định và tham số chạy thử.
  + `data/demo_keys/demo_private.pem`: khóa bí mật ECDSA định dạng PEM (không
    đặt mật khẩu, chỉ dùng cho demo).
  + `data/demo_keys/demo_public.pem`: khóa công khai ECDSA định dạng PEM.
  + `data/demo_keys/sample_doc.txt`: tệp văn bản mẫu đầu vào để ký và xác minh
    (kích thước tối đa cho phép: 100 MB).
  + `tests/test_vectors.json`: bộ test vector đối chiếu cho kiểm thử tự động.
- Output:
  + Tệp chữ ký DER xuất ra tại tham số `--sig` (mặc định `<tên_tệp>.sig`,
    ví dụ `data/demo_keys/sample_doc.txt.sig`).
  + `evidence/nonce_recovery_log.txt`: log chạy mô phỏng tái dùng nonce, phép
    toán khôi phục k và khóa bí mật d, cùng kết quả kiểm chứng chữ ký giả mạo.
  + `evidence/test_results.csv`: bảng tổng hợp các ca kiểm thử và kết quả.
- Mã thoát (Exit codes) của `src/main.py`:
  + `0`: Thành công / chữ ký HỢP LỆ.
  + `1`: Chữ ký KHÔNG hợp lệ (tệp bị sửa, sai khóa công khai hoặc sai chữ ký).
  + `2`: Lỗi đầu vào (thiếu tệp, sai định dạng khóa/có mật khẩu, tệp > 100 MB...).

5. CÁCH CHẠY CHƯƠNG TRÌNH (TỪ THƯ MỤC GỐC `Nhom5_DT11-main/`)

5.1. Chế độ menu tương tác (không truyền tham số):
  python src/main.py
  (Menu cung cấp các lựa chọn: 1. Tạo cặp khóa demo, 2. Ký tệp, 3. Xác minh
   chữ ký, 4. Mô phỏng tái dùng nonce & khôi phục khóa bí mật, 0. Thoát).

5.2. Chế độ dòng lệnh (CLI):
- Tạo cặp khóa demo mới (tạo `private.pem` và `public.pem` trong `--out-dir`):
  python src/main.py keygen --out-dir data/demo_keys

- Ký tệp văn bản mẫu có sẵn trong gói:
  python src/main.py sign --key data/demo_keys/demo_private.pem --file data/demo_keys/sample_doc.txt

- Xác minh chữ ký hợp lệ:
  python src/main.py verify --pub data/demo_keys/demo_public.pem --file data/demo_keys/sample_doc.txt

- Mô phỏng tái dùng nonce ECDSA & xuất lời giải toán học:
  python src/main.py nonce-reuse --curve secp256r1 --log evidence/nonce_recovery_log.txt

6. CHẠY BỘ KIỂM THỬ (TESTS)
Chạy kịch bản kiểm thử các trường hợp (ký/xác minh hợp lệ, sửa nội dung tệp,
đổi khóa công khai, trùng nonce, đầu vào biên/lỗi):
  python tests/test_cases.py

7. HƯỚNG DẪN TÁI HIỆN KẾT QUẢ
Bước 1: Mở terminal tại thư mục `Nhom5_DT11-main/`, kích hoạt môi trường ảo và
        cài gói từ `requirements.txt`.
Bước 2: Chạy lệnh ký và xác minh trên tệp mẫu:
        python src/main.py sign --key data/demo_keys/demo_private.pem --file data/demo_keys/sample_doc.txt
        python src/main.py verify --pub data/demo_keys/demo_public.pem --file data/demo_keys/sample_doc.txt
        (Kết quả in `[OK] Chữ ký HỢP LỆ.` và mã thoát `0`).
Bước 3: Thử sửa 1 ký tự trong tệp văn bản (hoặc dùng khóa công khai khác) rồi
        chạy lại lệnh `verify` -> chương trình báo `[FAIL] Chữ ký KHÔNG hợp lệ`
        và trả về mã thoát `1`.
Bước 4: Chạy mô phỏng tái dùng nonce:
        python src/main.py nonce-reuse --curve secp256r1 --log evidence/nonce_recovery_log.txt
Bước 5: Chạy bộ kiểm thử `tests/test_cases.py` và mở `evidence/test_results.csv`
        cùng `evidence/nonce_recovery_log.txt` để đối chiếu toàn bộ kết quả.

8. VIDEO DEMO (<= 5 PHÚT)
- Tệp video nộp kèm: `video_demo.mp4` (thời lượng tối đa 5 phút).
- Trường hợp dung lượng tệp lớn vượt giới hạn hệ thống nộp bài, truy cập qua
  liên kết dưới đây (đã bật quyền xem):
  Link video demo: [Điền liên kết Google Drive / YouTube tại đây nếu không đính kèm trực tiếp]
```[cite: 1, 2, 3, 5, 7, 9, 10, 11, 12, 13]