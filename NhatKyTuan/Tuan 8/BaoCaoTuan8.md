# BÁO CÁO BÀI THỰC HÀNH TUẦN 8
**Môn học:** Đồ Án Chuyên Ngành An Toàn Thông Tin

| Họ và tên: | Nhan Huỳnh Lâm | MSSV: | 2387700037 |
| :--- | :--- | :--- | :--- |
| **Lớp:** | 23DATA1 | **Thời gian thực hiện:** | 30/11/2026 – 05/12/2026 |

---

# HỆ THỐNG GIÁM SÁT AN NINH WINDOWS EVENT LOG BẰNG AI LOCAL (WINLOG SOC)
### Chạy lại bộ 600 ca, đo nhiệt độ GPU, sửa dữ liệu sinh ca và bổ sung luật LOLBin

---

## Tóm tắt

Tuần này em chạy lại toàn bộ bộ 600 ca trên máy local (GPU 4 GB) với ba thay đổi lớn: đo nhiệt độ/tải GPU và CPU khi chạy, tự dừng khi GPU đạt 80°C và lưu kết quả sau từng ca, sinh lại 70 ca dữ liệu bị lặp, thêm luật và prompt cho nhóm LOLBin. Số liệu trong các báo cáo cũ đã được cập nhật theo lần chạy mới.

**Kết quả chốt (600 ca, 150 tấn công / 450 bình thường):**

| Công cụ | TP | FN | FP | Precision | Recall | F1 | Accuracy | Giây/ca |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Qwen 2.5 3B | 135 | 15 | 0 | 100% | 90,0% | 0,947 | 97,5% | 6,1 |
| Llama 3.2 3B | 134 | 16 | 41 | 76,6% | 89,3% | 0,825 | 70,2% | 12,3 |
| DeepBlueCLI (mô phỏng regex) | 48 | 102 | 0 | 100% | 32,0% | 0,485 | 83,0% | – |
| Sigma (mô phỏng regex) | 50 | 100 | 0 | 100% | 33,3% | 0,500 | 83,3% | – |

Llama còn 119 ca UNKNOWN và 9 ca REVIEW (không tính là cảnh báo), nên Accuracy chỉ 70,2%. Theo từng bài, Qwen đạt Recall 96,0% (Bài 1), 94,0% (Bài 2), 80,0% (Bài 3).

**Điểm cần lưu ý (nói thẳng):**
- Luật LOLBin và việc sinh lại 70 ca được làm **sau khi đã xem kết quả trên chính bộ 600 ca này**, nên đây là điều chỉnh theo bộ test, không phải đánh giá độc lập. Phần tăng Recall của Qwen chủ yếu đến từ dữ liệu và luật, không phải từ AI: khi chỉ dùng AI, Qwen chỉ thêm đúng 1 ca TP.
- Ca 2 (VS Code chạy PowerShell hợp lệ) trong bộ 5 ca local vẫn bị cả hai mô hình báo ALERT sai; chưa tái hiện được việc ReAct hạ cảnh báo này.
- Số liệu trên 32.959 sự kiện log máy thật (Tuần 7) chưa chạy lại với code mới.
- DeepBlueCLI và Sigma trong bộ 600 ca là luật regex mô phỏng, không phải công cụ gốc.

---

## 1. Các thay đổi từ 30/11 đến 05/12/2026

| STT | Ngày | Việc đã làm | Minh chứng |
| :---: | :---: | :--- | :---: |
| 1 | 01/12 | Thu và đưa vào repo bộ log Windows thật (`An_Windows_Log_20261127_201830`, khoảng 35 nghìn dòng PowerShell, Security) cùng báo cáo ReAct 35K; chạy hybrid cho Qwen và Llama | Commit `5eee925` |
| 2 | 05/12 | Đo GPU/CPU khi chạy (nhiệt độ GPU, % GPU, % CPU, VRAM) | Hình 3 |
| 3 | 05/12 | Tự dừng khi GPU ≥ 80°C, đợi nguội còn ≤ 70°C rồi chạy tiếp; lưu CSV sau từng ca; thử lại khi ghi file bị khoá | Hình 2 |
| 4 | 05/12 | Chạy bộ 600 ca và so sánh với các lần chạy trước | Hình 4, 5 |
| 5 | 05/12 | Sinh lại 70 ca (Bài 2 và 3, ca 16–50) cho đa dạng; sửa lỗi XML khi lệnh có ký tự `&`, `<`, `>` | Mục 3 |
| 6 | 05/12 | Thêm luật và prompt LOLBin (msiexec, odbcconf, InstallUtil, MSBuild, pcalua, wmic) | Hình 1 |
| 7 | 05/12 | Thử thêm nhóm "tắt phòng thủ" rồi **hoàn tác** theo yêu cầu, giữ kết quả cũ | Mục 4 |
| 8 | 05/12 | Cập nhật `BAO_CAO_KET_QUA_600_CA_NHL.md`, `COMPARISON_REPORT.md` (thêm ghi chú) và báo cáo ReAct/local (đổi tên thành Tuần 8) | Các file trong `results/` |

> **Về hình minh chứng:** Hình 1, 2, 4, 5 là ảnh chụp màn hình thật VS Code ngày 05/12/2026. Hình 3 là bảng dựng lại từ `local_benchmark_metrics.csv` vì ảnh chụp thật bị cắt mất các cột nhiệt độ.

---

## 2. Đo nhiệt độ, tải máy và tạm dừng khi nóng

- Lớp `PeakSampler` trong `core/local_benchmark.py` lấy mẫu nền khi mô hình chạy, ghi giá trị cao nhất của nhiệt độ GPU, % GPU, % CPU và VRAM vào `results/local_benchmark_metrics.csv`. Đã bỏ giá trị VRAM gán cứng 2307 MiB.
- Không đo được nhiệt độ CPU (cần driver ngoài như LibreHardwareMonitor không chạy ổn trên máy này), nên chỉ đo nhiệt độ GPU; % CPU vẫn đo được. LibreHardwareMonitor đã được gỡ khỏi máy.
- Hàm `pace_model_calls` bọc các lệnh gọi mô hình: GPU ≥ 80°C thì tạm dừng, đợi ≤ 70°C mới chạy tiếp, ≥ 90°C thì dừng hẳn.
- Kết quả 5 ca × 2 mô hình: Qwen đỉnh 61–72°C, Llama 66–71°C, VRAM khoảng 2,3/4 GB; chưa chạm ngưỡng 80°C.

![Hình 2](images/anh2_tam_dung_gpu.png)
*Hình 2: Hàm tạm dừng khi GPU quá nóng.*

![Hình 3](images/hinh3.png)
*Hình 3 (dựng lại từ CSV): Kết quả đo nhiệt độ GPU, % GPU, % CPU, VRAM của 5 ca local.*

---

## 3. Sinh lại 70 ca dữ liệu

Kết quả Qwen Bài 2 tụt xuống còn 44% ở lần chạy đầu của tuần. Nguyên nhân gồm hai phần: nhiều ca tấn công trong Bài 2 và 3 chỉ là một sự kiện lặp lại (không đủ ngữ cảnh), và prompt mới không còn coi `-ep bypass` đơn lẻ là tấn công. Em sinh lại 35 ca Bài 2 và 35 ca Bài 3 thành chuỗi lệnh khác nhau, đồng thời sửa lỗi sinh file XML sai khi lệnh có ký tự đặc biệt (ca `b1_att_47` chứa `2>&1`).

## 4. Luật và prompt LOLBin

Thêm các mẫu hẹp vào `correlate_security_events` (ví dụ `msiexec /i` tới URL ngoài, `MSBuild` chạy tệp trong Public/Temp) và một dòng tương ứng vào prompt, kèm dòng "bình thường" để tránh báo nhầm khi cài MSI cục bộ.

![Hình 1](images/anh1_luat_lolbin.png)
*Hình 1: Thay đổi trong `core/analyze.py` (git diff).*

Nhóm luật "tắt phòng thủ" (Add-MpPreference, v.v.) đã thử nhưng không giữ lại; kết quả và mã được hoàn về bản trước đó.

---

## 5. Kết quả chạy 600 ca qua các lần

![Hình 4](images/anh4_ket_qua_600.png)
*Hình 4: Bảng tổng thể 600 ca (`comparison_summary.csv`).*

![Hình 5](images/anh5_bao_cao.png)
*Hình 5: Báo cáo kết quả 600 ca đã cập nhật số liệu mới.*

Qwen còn bỏ sót 15 ca: `b1_29`, `b1_41`, `b2_32`, `b2_45`, `b2_47`, `b3_17`, `b3_18`, `b3_21`, `b3_22`, `b3_25`, `b3_45`, `b3_47`, `b3_48`, `b3_49`, `b3_50` (đa số là Bài 3, nhóm né tránh phòng thủ). Llama báo động giả 38 ca ở Bài 2 và 3 ca ở Bài 3.

Thời gian chạy trọn bộ 600 ca khoảng 3,5–4 giờ cho hai mô hình.

---

## 6. Hạn chế và việc cần làm tiếp

- Chạy một bộ test độc lập (hoặc chia bộ dev/test) để số liệu không bị ảnh hưởng bởi việc chỉnh luật theo kết quả.
- Chạy lại 32.959 sự kiện log thật với code mới để đo FPR thực tế.
- Xử lý 15 ca Qwen còn sót, chủ yếu nhóm né tránh phòng thủ ở Bài 3.
- Tìm cách giảm UNKNOWN của Llama (119 ca) và báo động giả ở Bài 2.
- Đo nhiệt độ CPU nếu có công cụ phù hợp.
- Đo riêng tác dụng của ReAct trên 600 ca: ReAct đã bật khi chạy nhưng kết quả không ghi ca nào gọi ReAct; cần thêm cột ghi lại hoặc chạy so sánh bật/tắt.
