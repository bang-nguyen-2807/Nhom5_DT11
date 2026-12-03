MINH CHỨNG CÁ NHÂN - NGUYÊN - NHÓM 5, ĐỀ TÀI 11
======================================================================

Phần việc:
- Tổng hợp bảng ca kiểm thử: sửa tệp, đổi khóa công khai, chữ ký hỏng,
  trùng nonce, phòng thủ bằng nonce riêng, trường hợp biên và lỗi.
- Chạy công cụ và lưu kết quả thật tại evidence/test_results.csv.
- Lưu log demo khôi phục khóa kèm lời giải toán học tại
  evidence/nonce_recovery_log.txt.

Tái hiện từ thư mục gốc repository:

    python -m pip install -r requirements.txt
    python tests/test_cases.py
    python src/main.py nonce-reuse --log evidence/nonce_recovery_log.txt

Kết quả đạt yêu cầu:
- Ít nhất 10 trường hợp kiểm thử và toàn bộ có trạng thái PASS.
- Log thể hiện r1 == r2, khôi phục đúng nonce k và khóa bí mật d.
- Kịch bản phòng thủ dùng nonce CSPRNG riêng không phát hiện trùng nonce.

Lưu ý an toàn: mọi khóa, nonce và thông điệp trong evidence đều là dữ liệu
demo sinh riêng trên máy của nhóm; không chứa khóa hay dữ liệu cá nhân thật.
