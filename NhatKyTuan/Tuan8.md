# Nhật Ký Tuần 8

- **Thời gian thực hiện**: 30/11/2026 – 06/12/2026
- **Thành viên tham gia**: Lâm, Thắng
- **Báo cáo đầy đủ**: [Tuan 8/BaoCaoTuan8.md](Tuan%208/BaoCaoTuan8.md)

---

## 1. Mục Tiêu Trong Tuần
- Chạy lại bộ 600 ca có đo nhiệt độ GPU.
- Đưa ReAct về vòng lặp thật.
- Mở rộng bộ kịch bản demo.

---

## 2. Công Việc Chi Tiết
- Thắng: sửa ReAct thành vòng lặp nhiều lượt, chạy thêm với lô UNKNOWN, đo trên laptop RTX 4050 (commit `5ff2640`).
- Lâm: chạy lại 600 ca, sinh lại 70 ca Bài 2 và 3, thêm luật LOLBin, mở rộng demo lên 19 kịch bản.

---

## 3. Kết Quả Đạt Được
- Bộ 600 ca: Qwen đạt F1 0,947; chỉ dùng luật đã đạt 0,944.

---

## 4. Khó Khăn & Vấn Đề Gặp Phải
- 70 ca và luật LOLBin được sửa sau khi đã xem kết quả trên chính bộ 600 ca, nên con số này lạc quan.
- ReAct chưa được đo bật/tắt trên cùng dữ liệu.

---

## 5. Kế Hoạch Tuần Tiếp Theo
- Lưu dữ liệu dashboard, thêm xử lý cảnh báo.
