# BÁO CÁO BÀI THỰC HÀNH TUẦN 7

**Môn học:** Đồ Án Chuyên Ngành An Toàn Thông Tin

| Họ và tên: | Nhan Huỳnh Lâm<br>Trần Minh Thắng | MSSV: | 2387700037<br>2387700063 |
| :--- | :--- | :--- | :--- |
| **Lớp:** | 23DATA1 | **Ngày thực hiện:** | 29/11/2026 |

---

# HỆ THỐNG GIÁM SÁT AN NINH WINDOWS EVENT LOG BẰNG AI LOCAL

### Triển khai và đánh giá Qwen 2.5 3B so với Llama 3.2 3B

---

## Tóm tắt tuần 7

Tuần này nhóm tập trung bổ sung phần còn thiếu của góp ý số 3 và số 5 từ giảng viên: đo tỷ lệ báo động giả trên log hoạt động bình thường thu từ máy thật và mở rộng so sánh với các công cụ không dùng AI chạy bản thật. Dữ liệu log được thu trực tiếp từ laptop thật của thành viên (NHAN-LAM-LAPTOP, tổng 33.017 sự kiện trong 3 file `.evtx` / 32.959 sự kiện trong CSV gộp: Security và PowerShell/Operational từ 21/11 đến 24/11/2026, Windows PowerShell cổ điển từ 12/11 đến 24/11/2026).

Nhóm triển khai song song hai hướng đánh giá trên cùng nguồn log máy thật và hoàn thiện giao diện quản trị:

- **Thắng:** Đánh giá theo đúng luồng hệ thống (12 Event ID agent thu, qua bộ lọc nhiễu, cắt cửa sổ 10 phút) trên laptop local (lượt 24/11) so sánh Qwen 2.5 3B, Llama 3.2 3B, luật của nhóm, DeepBlueCLI bản thật và Hayabusa + Sigma bản thật; thử nghiệm mở rộng thêm 13 Event ID và hướng dẫn nhận biết nhiễu trên Google Colab (lượt 25/11, prompt khoá bằng SHA-256 trước khi kiểm tra); vá lỗi né bộ lọc nhiễu, sửa lỗi sau review và chạy kiểm thử (80/80 bài đạt).
- **Lâm:** Xuất toàn bộ 32.959 sự kiện máy thật và quét trọn vẹn 4 lượt trên Kaggle GPU Tesla T4 (Kịch bản 3 Thuần AI và Kịch bản 2 Hybrid kết hợp luật tương quan + AI + thẩm định vòng 2) cho Qwen 2.5 3B và Llama 3.2 3B; tổng hợp lý do đề xuất chọn Qwen 2.5 3B (Hybrid) làm mô hình chính; viết lại giao diện Web SOC Dashboard.

**Giải thích khác biệt số liệu giữa hai phần:** Dù dùng chung log từ cùng một laptop, phần của Thắng đi đúng luồng hệ thống (chỉ đọc 12 Event ID đã lọc nhiễu và chấm theo cửa sổ 10 phút) nên tỷ lệ báo nhầm của Qwen là 2,8% (3/107 cửa sổ). Phần của Lâm đưa toàn bộ 32.959 sự kiện CSV (bao gồm 14.898 sự kiện 5379 và 4.997 sự kiện 4907) vào mô hình theo lô ~25 sự kiện nên tỷ lệ báo nhầm của Qwen là 6,19% ở Kịch bản 2 (87/1.406 lô).

---

## 1. Góp ý của giảng viên và tình trạng thực hiện

| STT | Yêu cầu của giảng viên | Đã làm trong tuần 7 | Tình trạng |
| :---: | :--- | :--- | :--- |
| 1 | Lấy Security log làm nguồn chính, tập trung vào vận hành cảnh báo từ Windows tới Telegram | Giữ nguyên luồng vận hành. Thử thêm 13 Event ID mới nhưng báo nhầm tăng mạnh nên giữ agent thu 12 ID (`ENABLE_EXTENDED_IDS=0`). Hoàn thiện giao diện SOC Dashboard | Quay video demo |
| 2 | Pipeline chạy ổn định, không gửi trùng cảnh báo | Vá lỗi né bộ lọc nhiễu trong `core/analyze.py`, bổ sung kiểm thử (80/80 đạt) | Xong phần code |
| 3 | Dữ liệu đánh giá phần lớn là log bình thường | Đo trên log bình thường từ laptop thật: 107 cửa sổ (lượt 24/11), 51 cửa sổ kiểm tra (lượt 25/11), và quét đủ 32.959 sự kiện máy thật trên Kaggle | Đã có log thật |
| 4 | Bộ đánh giá có nhãn, lưu CSV từng ca trong repo | Lưu đầy đủ `combined_results_24112026.csv`, `combined_results_full_test.csv`, `combined_results_full_base.csv` và 4 bộ CSV/JSON quét 32.959 sự kiện. Prompt khoá bằng SHA-256 (`prompt_freeze.json`) trước khi kiểm tra | Xong |
| 5 | Bảng so sánh Qwen, Llama và một công cụ không dùng AI | Bổ sung Hayabusa (chạy bộ luật Sigma thật) bên cạnh DeepBlueCLI bản thật, chấm mọi công cụ trên cùng tập ca | Xong |
| 6 | Số đo độ trễ từ lúc sinh sự kiện tới lúc nhận cảnh báo | Đo thời gian xử lý từng ca trên laptop (mục 2.1.4). Trong `results/latency.csv` có thêm 30 dòng đo ngày 22/11 nhưng chưa chạy lại trọn phiên và xuất lại `LATENCY_REPORT.md` | Cần đo lại độ trễ đầu cuối |
| 7 | Dọn repo cho gọn, code để ở một thư mục chính | Xoá 1 file md thừa (`data_normal_heavy/COMPARISON_REPORT.md`). Thư mục Windows Log (~94,6 MB log thô) và vài file kết quả thử 10 sự kiện mới đưa lên repo, cần rà soát dọn ở tuần tới | Còn file thừa |

---

## 2. Phần thực hiện của Thắng

### 2.1. Đo báo động giả trên log máy thật (lượt 24/11, 12 Event ID)

#### 2.1.1. Cách thực hiện

- **Ca bình thường:** Log Security và PowerShell/Operational từ laptop thật (21–24/11/2026), cắt thành các cửa sổ 10 phút bằng `eval_real/build_normal_cases.ps1`, ẩn danh tên máy, email và thư mục người dùng.
- **Ca tấn công:** Các ca có nhãn trong `eval_real/labels.json` (từ DeepBlueCLI và EVTX-to-MITRE), gồm 14 ca scored (có dấu vết trong 12 ID agent thu) và 2 ca coverage (tạo dịch vụ / tài khoản mới: 7045, 4720, 4728, 4732).
- **Quy tắc chấm công bằng:** DeepBlueCLI và Hayabusa đọc toàn bộ file `.evtx`; Qwen, Llama và luật của nhóm chỉ thấy 12 Event ID agent thu. Phát hiện duy nhất dạng "Log Clear" (dấu vết người tạo mẫu) tính là NORMAL. Nhãn UNKNOWN tính là bỏ sót ở ca tấn công và không tính là báo nhầm ở ca bình thường. Loại 8 ca có công cụ lỗi hoặc bị antivirus chặn (gồm 3 ca tấn công và 5 cửa sổ bình thường) để mọi công cụ chấm trên cùng tập ca (107 cửa sổ bình thường và 16 ca tấn công).

![Hình 1](images/hinh1.png)
*Hình 1: 112 thư mục cửa sổ 10 phút trong `eval_real/cases/_normal_evtx`. Ở lượt 24/11 có 5 cửa sổ bị loại vì công cụ lỗi, còn 107 cửa sổ được chấm.*

![Hình 2](images/hinh2.png)
*Hình 2: Hayabusa (+ Sigma thật) chạy trên các cửa sổ log bình thường, tính cảnh báo từ mức medium trở lên.*

![Hình 3](images/hinh3.png)
*Hình 3: DeepBlueCLI chạy trên các cửa sổ log bình thường (ảnh chụp lại sau khi sửa lỗi script `run_deepblue.ps1` ở mục 2.3 nên 5 cửa sổ PowerShell mã hoá như 0820, 0830, 1110, 1830, 1840 đều chạy thành công và báo ALERT).*

#### 2.1.2. Kết quả lượt 24/11

| Công cụ | Bắt tấn công scored (14 ca) | Bắt coverage (2 ca) | Báo nhầm (107 cửa sổ) | UNKNOWN (bình thường) | Precision (16 ca)* | F1 (16 ca)* |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Qwen 2.5 3B (luật + AI) | 10/14 = 71,4% | 2/2 | 3 = 2,8% | 2 | 80,0% | 0,774 |
| Llama 3.2 3B (luật + AI) | 11/14 = 78,6% | 2/2 | 1 = 0,9% | 6 | 92,9% | 0,867 |
| Luật của nhóm (không AI) | 8/14 = 57,1% | 2/2 | 0 = 0,0% | 0 | 100,0% | 0,769 |
| DeepBlueCLI (bản thật) | 11/14 = 78,6% | 2/2 | 20 = 18,7% | 0 | 39,4% | 0,531 |
| Hayabusa + Sigma (bản thật) | 11/14 = 78,6% | 2/2 | 13 = 12,1% | 0 | 50,0% | 0,619 |
| Sigma mô phỏng (regex) | 7/14 = 50,0% | 1/2 | 1 = 0,9% | 0 | 88,9% | 0,640 |

*Ghi chú: Precision và F1 được tính gộp trên 16 ca tấn công (14 scored + 2 coverage) đúng theo công thức trong `eval_real/run_combined_eval.py` và `eval_real/SO_SANH_CONG_CU_GOP_24112026.md`. Nếu tính đủ cả 5 cửa sổ bình thường từng bị loại (112 cửa sổ sau khi sửa script DeepBlueCLI), báo nhầm của DeepBlueCLI tăng lên 25/112 (22,3%), Hayabusa 18/112 (16,1%), Llama 2/112 (1,8%), còn Qwen giữ 3/112 (2,7%) và luật nhóm giữ 0/112.*

![Hình 4](images/hinh4.png)
*Hình 4: Tỷ lệ bắt tấn công (scored, 14 ca) và tỷ lệ báo nhầm (107 cửa sổ bình thường) của các công cụ ở lượt 24/11.*

#### 2.1.3. Nhận xét

- Hai công cụ quy tắc bản thật bắt được nhiều tấn công (11/14) nhưng báo nhầm cao: DeepBlueCLI chủ yếu báo "Multiple admin logons for one account" và "Suspicious Command Line"; Hayabusa báo "Potentially Malicious PwSh" trên các hoạt động PowerShell bình thường.
- Luật của nhóm không báo nhầm cửa sổ nào (0/107) nhưng chỉ bắt 8/14. Phần AI giúp bắt thêm các ca thiếu chữ ký tĩnh: Qwen bắt thêm `dbc_psattack` và `dbc_metasploit_psexec_powershell`; Llama bắt thêm `dbc_password_spray` và 2 ca OpenSSH (`e2m_openssh_install`, `e2m_openssh_activation`).
- Khoảng tin cậy 95% của tỷ lệ bắt tấn công còn rộng (Qwen: 45%–88%, Llama: 52%–92%), do đó mức chênh 1–2 ca giữa hai mô hình chưa đủ kết luận ý nghĩa thống kê.

#### 2.1.4. Thời gian xử lý trên laptop local

Lượt 24/11 chạy tuần tự trên laptop của nhóm (GPU RTX 4050 6 GB, Ollama), theo dõi nhiệt độ GPU liên tục (lấy từ `eval_real/combined_results_24112026.csv` và `eval_real/gpu_log_24112026.csv`):

| Công cụ | Trung vị mỗi ca | Tổng thời gian | Ca chậm nhất |
| :--- | :---: | :---: | :---: |
| Qwen 2.5 3B (luật + AI) | 11,2 giây | 99 phút (131 ca) | 1.629 giây (27 phút) |
| Llama 3.2 3B (luật + AI) | 12,1 giây | 103 phút (131 ca) | 1.692 giây (28 phút) |
| Luật của nhóm (không AI) | < 0,01 giây | ~3 giây (2,69 giây) | 0,68 giây |
| Sigma mô phỏng (regex) | < 0,01 giây | ~3 giây (3,02 giây) | 0,86 giây |
| DeepBlueCLI (bản thật) | 0,17 giây | 5,6 phút (143 file) | - |

- Với Qwen, trung vị ca bình thường là 11,2 giây, ca tấn công là 13,4 giây. Ca chậm nhất ở cả hai mô hình là cửa sổ `lam_normal_20261123_0830` do chứa rất nhiều lệnh PowerShell mã hoá (Hayabusa ghi 225 phát hiện, DeepBlueCLI 224) - cho thấy nếu lô cực lớn đi thẳng vào hệ thống thật sẽ gây nghẽn cảnh báo hàng chục phút.
- Nhiệt độ GPU cao nhất 73,3°C, trung bình 55,2°C, có 2.984 giây ở mức ≥ 60°C.
- Hayabusa ở lượt 24/11 ghi tổng thời gian cả thư mục nên không đưa vào bảng trên; sau khi sửa cách tính theo ca (mục 2.3), trung vị của Hayabusa là 0,16 giây/ca.
- Tham khảo tốc độ cùng mã nguồn trên Google Colab GPU T4 (lượt 25/11, bộ ID mở rộng): trung vị trên các ca có gọi AI (đã loại 12 ca NOISE_ONLY) là 8,95 giây/ca với Qwen và 11,97 giây/ca với Llama (nếu tính gộp cả 12 ca NOISE_ONLY tốn 0 giây là 8,29 giây và 11,18 giây). Đây mới là thời gian xử lý tại server/mô hình, chưa phải độ trễ đầu cuối tới Telegram.

### 2.2. Thử thêm 13 Event ID mới và hướng dẫn nhận biết nhiễu (lượt 25/11)

#### 2.2.1. Thiết kế thí nghiệm và phễu dữ liệu

- Bổ sung 13 Event ID ngoài 12 ID mặc định (4798, 4799, 4672, 5382, 4797, 4738, 4647, 4616, 1100, 4719, 4103, 400, 800), bỏ ở mức code các ID chỉ mang tính nhiễu hệ thống (như 5379, 4907, 5058, 5061, 600, 403...), kèm bảng mô tả dấu hiệu tấn công và hoạt động bình thường trong prompt.
- Chia log theo thời gian với mốc 2026-11-22 00:00: phần chỉnh (dev: 12/11 → 21/11) và phần kiểm tra (test: 22/11 → 24/11). Hướng dẫn chỉ được chỉnh qua 2 vòng trên phần dev, sau đó khoá prompt bằng SHA-256 trong `eval_real/prompt_freeze.json` (commit `e9e3c8b`) trước khi chạy phần test trên Google Colab (GPU T4, Ollama 0.40.18).
- Chạy thêm lượt đối chứng (`NOISE_GUIDANCE=0`) chỉ bỏ cột "hoạt động bình thường" của nhóm ID mới (cột dấu hiệu tấn công vẫn giữ điều kiện đã chỉnh trên dev).

| Giai đoạn lọc (nguồn 3 file .evtx: 33.017 sự kiện) | Phần chỉnh (dev, < 22/11) | Phần kiểm tra (test, 22–24/11) |
| :--- | :---: | :---: |
| Tổng sự kiện trong .evtx | 10.340 | 22.677 |
| Thuộc 25 Event ID được đọc (trước bộ lọc nhiễu) | 1.440 | 2.959 |
| Còn lại sau bộ lọc nhiễu (đưa vào luật / AI) | 659 | 1.299 |
| Số cửa sổ 10 phút được dựng | 98 | 62 *(11 chỉ toàn nhiễu NOISE_ONLY → chấm 51 cửa sổ)* |

![Hình 5](images/hinh5.png)
*Hình 5: File `eval_real/prompt_freeze.json` ghi thời điểm khoá, commit `e9e3c8b`, mã SHA-256 của `analyze.py` và hai bản prompt.*

#### 2.2.2. Kết quả trên phần kiểm tra (51 cửa sổ bình thường + 13 scored + 2 coverage)

| Công cụ | Bắt tấn công scored (13 ca) | Bắt coverage (2 ca) | Báo nhầm (51 cửa sổ) | UNKNOWN (bình thường) | Precision | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Qwen 2.5 3B (luật + AI) | 9/13 = 69,2% | 2/2 | 10 = 19,6% | 1 | 52,4% | 0,611 |
| Llama 3.2 3B (luật + AI) | 9/13 = 69,2% | 2/2 | 17 = 33,3% | 10 | 39,3% | 0,512 |
| Qwen 2.5 3B - đối chứng (`NOISE_GUIDANCE=0`) | 9/13 = 69,2% | 2/2 | 10 = 19,6% | 3 | 52,4% | 0,611 |
| Llama 3.2 3B - đối chứng (`NOISE_GUIDANCE=0`) | 10/13 = 76,9% | 2/2 | 14 = 27,5% | 13 | 46,2% | 0,585 |
| Luật của nhóm (không AI) | 8/13 = 61,5% | 2/2 | 0 = 0,0% | 0 | 100,0% | 0,800 |
| DeepBlueCLI (bản thật) | 10/13 = 76,9% | 2/2 | 18 = 35,3% | 0 | 40,0% | 0,533 |
| Hayabusa + Sigma (bản thật) | 10/13 = 76,9% | 2/2 | 15 = 29,4% | 0 | 44,4% | 0,571 |
| Sigma mô phỏng (regex) | 7/13 = 53,8% | 1/2 | 6 = 11,8% | 0 | 57,1% | 0,552 |

Đối chiếu số cửa sổ báo nhầm trên 55 cửa sổ chung giữa lượt 24/11 và lượt 25/11 (22–24/11, đã bỏ 5 cửa sổ lỗi ở lượt 24/11):

| Mô hình | 24/11 (12 ID) | 25/11 (25 ID, có cột bình thường) | 25/11 (25 ID, đối chứng) |
| :--- | :---: | :---: | :---: |
| Qwen 2.5 3B | 2 | 7 | 7 |
| Llama 3.2 3B | 1 | 12 | 11 |

#### 2.2.3. Nhận xét và kết luận

- Cột hướng dẫn "hoạt động bình thường" không cải thiện kết quả: Qwen vẫn báo nhầm 10/51 ở cả hai lượt; Llama thậm chí giảm báo nhầm khi bỏ cột này (17 → 14/51).
- Mở rộng thêm 13 Event ID làm báo nhầm tăng mạnh mà không bắt thêm ca tấn công nào: trên 55 cửa sổ chung, Qwen tăng từ 2 lên 7 và Llama từ 1 lên 12. Llama còn mất 2 ca OpenSSH (từ ALERT thành UNKNOWN) do bị ngập sự kiện 4103.
- Prompt dài gây nhiễu mô hình 3B: ở ca `dbc_sliver_c2_full`, Qwen chép nguyên hai câu hướng dẫn về sự kiện 4672 vào trường giai đoạn tấn công (Hình 6).
- Dao động khi chạy lặp (12 ca × 2 mô hình trên Colab T4): chạy lại y hệt (nhiệt độ 0) vẫn đổi 1/24 nhãn; chạy 2 mô hình song song đổi 2/24; giữ mô hình trong VRAM đổi 3/24 mà chỉ nhanh hơn 10–25%. Do đó nhóm chỉ dùng chế độ chạy tuần tự cho các số đo chính thức.
- **Kết luận:** Giữ agent thu đúng 12 Event ID như cũ (`ENABLE_EXTENDED_IDS=0`) với mô hình 3B.

![Hình 6](images/hinh6.png)
*Hình 6: Trường `stages` của Qwen ở ca `dbc_sliver_c2_full` lẫn hai câu chép nguyên văn từ hướng dẫn nhận biết nhiễu sự kiện 4672.*

### 2.3. Vá lỗi lọc nhiễu, sửa lỗi sau review và kiểm thử

- **Vá lỗ hổng né bộ lọc nhiễu trong `core/analyze.py` (commit `65c3566`, `c7b011a`, `97c075c`, `f5856bb`):**
  - Chống giả mạo tiến trình hệ thống ngoài thư mục tin cậy (MITRE T1036 Masquerading): chỉ tin tên tiến trình nền khi nằm trong thư mục hệ thống không ghi được (hỗ trợ ổ đĩa bất kỳ, loại trừ thư mục tạm như `Windows\Temp`, thêm ngoại lệ `OneDriveStandaloneUpdater.exe`).
  - Thay bộ lọc sự kiện 4104 theo chuỗi "Set-StrictMode" (kẻ tấn công dễ lợi dụng để giấu script) bằng kiểm tra header module CDXML tự sinh kèm điều kiện không có dấu hiệu tấn công từ luật.
  - Siết 4798/4799 chỉ tin tiến trình nằm ngay trong System32/SysWOW64 (và `C:\Windows\explorer.exe`); nhóm ID mới chỉ đọc đúng kênh log; coi `net localgroup administrators` đứng một mình là trinh sát; mặc định tắt nhóm ID mới trên hệ thống thật (`ENABLE_EXTENDED_IDS=0`). (Các sửa đổi sau commit khoá `e9e3c8b` không làm thay đổi số liệu mục 2.2.)
- **Sửa script đánh giá và ẩn danh (`97c075c`):**
  - Sửa `eval_real/run_deepblue.ps1` bỏ try + Stop để lỗi giải mã base64 ở một sự kiện không làm dừng cả file (nhờ đó 5 cửa sổ nặng của phần kiểm tra chạy trọn vẹn và cho ra kết quả thực 18/51).
  - Sửa `eval_real/run_hayabusa.py` tính thời gian chia đều theo từng ca (0,16 giây/ca) thay vì ghi tổng thời gian cả thư mục.
  - Cải tiến `eval_real/colab_pack.py` đổi tên tài khoản ẩn danh sang tên giả giống thật (minhanh, quocbao, svcapp01) thay vì USER01 cho các lượt chạy sau.
- **Kiểm thử tự động:** Bổ sung `tests/test_full_log.py` và các bài test chống né bộ lọc trong `tests/test_detection.py`. Chạy lại toàn bộ ngày 29/11: 80/80 bài kiểm thử đạt (OK).

![Hình 7](images/hinh7.png)
*Hình 7: Chạy toàn bộ 80 bài kiểm thử (`python -m unittest discover -s tests`) ngày 29/11: OK.*

---

## 3. Phần thực hiện của Lâm

### 3.1. Kết quả tổng hợp quét 32.959 sự kiện log máy thật (KB2 vs KB3)

Xuất toàn bộ 32.959 sự kiện từ máy cá nhân đang vận hành bình thường (NHAN-LAM-LAPTOP, file `All_Security_PowerShell.csv`) gồm 3 kênh:

- Security: 28.285 sự kiện (21/11 09:02 → 24/11 19:31, giới hạn dung lượng mặc định 20 MB).
- Windows PowerShell: 3.553 sự kiện (12/11 00:59 → 24/11 19:32).
- Microsoft-Windows-PowerShell/Operational: 1.121 sự kiện (21/11 21:48 → 24/11 19:32).

Máy được coi là không bị tấn công trong thời gian thu log, nên mọi lô ALERT được tính là báo nhầm; lô UNKNOWN không tính là báo nhầm cũng không tính là xác nhận an toàn. Toàn bộ dữ liệu được quét qua 2 mô hình trên Kaggle GPU Tesla T4 theo hai kịch bản:

- **Kịch bản 3 (Thuần AI - `core/scan_windows_log.py`):** Đưa trực tiếp log cho AI kèm vòng tự thẩm định thứ hai (`verify_alert`, chưa có gợi ý từ bộ luật).
- **Kịch bản 2 (Hybrid - Luật tương quan MITRE + AI + Thẩm định vòng 2):** Chạy thêm lớp luật tương quan cứng và truyền gợi ý ngữ cảnh (Correlation Hints) vào AI trước khi thẩm định vòng 2.

Bảng số liệu tổng hợp đối soát trực tiếp từ 4 file CSV kết quả (`scan_windows_log__NHL_26112026.csv` và `scan_hybrid__NHL_26112026.csv`):

| Chỉ số | Qwen 2.5 (KB3: Thuần AI) | Qwen 2.5 (KB2: Hybrid) | Llama 3.2 (KB3: Thuần AI) | Llama 3.2 (KB2: Hybrid) |
| :--- | :---: | :---: | :---: | :---: |
| Tổng số sự kiện | 32.959 | 32.959 | 32.959 | 32.959 |
| Tổng số lô (batches) | 1.309 | 1.406 | 1.309 | 1.406 |
| Xác nhận bình thường (NORMAL) | 702 (53,6%) | 867 (61,7%) | 138 (10,5%) | 139 (9,9%) |
| Trung lập / chưa kết luận (UNKNOWN) | 432 (33,0%) | 368 (26,2%) | 1.159 (88,5%) | 1.257 (89,4%) |
| Cảnh báo giả (ALERT / FPR trên số lô) | 98 (7,49%) | 87 (6,19%) | 1 (0,08%) | 0 (0,00%) |
| Lô lỗi suy luận (ERROR)* | 77 (5,88%) | 84 (5,97%) | 11 (0,84%) | 10 (0,71%) |
| Báo động giả bị vòng 2 chặn | 15 lô | 9 lô | 0 lô (xác nhận lô #730) | 2 lô (#785, #1177) |
| Luật tương quan cứng kích hoạt | Không dùng luật | 0 | Không dùng luật | 0 |
| Tổng thời gian chạy (GPU T4) | 02:57:26 | 03:10:48 | 01:46:15 | 01:48:14 |
| Thời gian trung bình / lô | 8,13 giây | 8,14 giây | 4,87 giây | 4,62 giây |
| Thông lượng (sự kiện/giây) | 3,09 | 2,88 | 5,17 | 5,07 |

*Ghi chú: Các lô ERROR phát sinh chủ yếu do JSON trả về từ mô hình bị cắt giữa chừng (Unterminated string) hoặc quá thời gian chờ kết nối Ollama. Hai kịch bản chia lô khác nhau (1.309 và 1.406 lô) nên không so từng lô 1-1. Ngoài ra, bộ lọc `is_benign_noise()` trong `scan_windows_log.py` chưa khớp tên trường đọc từ CSV nên đã loại 0/32.959 sự kiện (thấy ở Hình 9), khiến toàn bộ sự kiện nền như 5379 và 4907 đều đi vào mô hình.*

### 3.2. Triển khai thực nghiệm trên Kaggle GPU T4

Mã nguồn `core/` và tệp `All_Security_PowerShell.csv` được đưa lên Kaggle Notebook chạy Ollama trong container với hai mô hình lượng tử hoá 4-bit (`qwen2.5:3b-instruct-q4_K_M` và `llama3.2:3b-instruct-q4_K_M`). Sự kiện được gom lô theo ngưỡng `MAX_BATCH_CHARS = 14.000` ký tự (tối đa 40 sự kiện/lô) và chạy tuần tự.

![Hình 8](images/hinh8.png)
*Hình 8: Cài đặt Ollama trên Kaggle GPU T4 và tải hai mô hình 4-bit (qwen2.5:3b-instruct-q4_K_M, llama3.2:3b-instruct-q4_K_M).*

![Hình 9](images/hinh9.png)
*Hình 9: Tiến trình quét Kịch bản 3 (`core/scan_windows_log.py`) với cơ chế tự thẩm định vòng 2 đang bật.*

![Hình 10](images/hinh10.png)
*Hình 10: Minh họa cảnh báo của Qwen 2.5 ở Kịch bản 3 kèm mã EventRef, lập luận và kết quả xác nhận vòng 2.*

![Hình 11](images/hinh11.png)
*Hình 11: Quét xong 1.406 lô (32.959 sự kiện) ở Kịch bản 2 (Qwen: 87 ALERT) và đóng gói tệp CSV, JSON kết quả.*

![Hình 12](images/hinh12.png)
*Hình 12: Các tệp kết quả thực nghiệm (`scan_windows_log_` và `scan_hybrid_`) được tải về máy để đối chiếu.*

### 3.3. Phân tích kết quả và đề xuất lựa chọn mô hình chính

- **Bộ luật tương quan cứng không gây báo nhầm:** Trong cả 1.406 lô của Kịch bản 2, luật tương quan cứng kích hoạt 0 lần (không tạo báo động giả trên máy sạch; kết quả này chưa đánh giá khả năng bắt tấn công của luật).
- **Hiệu quả của Kịch bản 2 (Hybrid) với Qwen 2.5 3B:** Khi có thêm gợi ý ngữ cảnh từ bộ luật (Correlation Hints), tỷ lệ lô Qwen tự tin kết luận NORMAL tăng từ 53,6% (702/1.309 lô) lên 61,7% (867/1.406 lô), tỷ lệ UNKNOWN giảm từ 33,0% (432 lô) xuống 26,2% (368 lô), và vòng 2 chặn thêm 9 lô báo nhầm, kéo số cảnh báo từ 98 (7,49%) xuống 87 (6,19%).
- **Hành vi của Llama 3.2 3B:** Kịch bản 3 chỉ phát sinh 1 ALERT duy nhất tại lô #730 (14 sự kiện 4688 tạo tiến trình liên tiếp trong 47 giây). Sang Kịch bản 2, vòng 2 chặn thêm 2 lô (#785, #1177) đưa báo nhầm về 0% với tốc độ nhanh nhất (4,62 giây/lô). Tuy nhiên, Llama để tới 89,4% số lô (1.257/1.406) ở trạng thái UNKNOWN và chỉ khẳng định được 139 lô NORMAL.
- **Nguyên nhân chính gây báo nhầm ở Qwen:** Thống kê từ hai file danh sách cảnh báo cho thấy phần lớn cảnh báo giả của Qwen tập trung vào các sự kiện hệ thống nền chưa được lọc ở đầu vào CSV:
  - Đọc kho thông tin đăng nhập Windows (Event ID 5379 - Enumerate / Read Credentials): 56/98 lô (KB3) và 55/87 lô (KB2).
  - Cập nhật hệ thống Windows (Event ID 4907 / TiWorker.exe trong WinSxS): 20/98 lô (KB3) và 6/87 lô (KB2).
  - Hoạt động PowerShell nền (400/4104): 10/98 lô (KB3) và 10/87 lô (KB2).
  - Đăng nhập thông tin xác thực tường minh (4648): 3/98 lô (KB3) và 1/87 lô (KB2).

![Hình 13](images/hinh13.png)
*Hình 13: Biểu đồ so sánh phân bố nhãn trên log máy thật, tốc độ suy luận trung bình và kết quả lần chạy 2 (18/11) trên bộ 600 ca tự sinh (trong đó Sigma Rules là bản mô phỏng regex).*

#### 3.3.1. Bốn lý do đề xuất chọn Qwen 2.5 3B (Kịch bản 2 Hybrid) làm mô hình chính

1. **Khả năng phát hiện tấn công (Recall & F1) tốt hơn trên benchmark 600 ca, giảm nguy cơ bỏ lọt tấn công:** Trong vận hành SOC, bỏ sót tấn công (False Negative) nguy hiểm hơn báo động giả (False Positive). Trên bộ 600 ca lần chạy 2 (18/11), Qwen đạt Accuracy 86,3%, Recall 48,0% (72/150), F1 0,640, vượt Llama (Accuracy 70,7%, Recall 39,3% = 59/150, F1 0,565); riêng Bài 2 (chuỗi tấn công đa bước), Qwen đạt Recall 56,0% / F1 0,718 so với Llama 32,0% / F1 0,485. Sau khi nâng cấp bộ luật ngày 20/11 (`benchmark600_luat_20112026`), Qwen đạt 108/150 (Recall 72,0%, Accuracy 93,0%, FP 0/450).
2. **Llama 3.2 gặp hiện tượng "né tránh kết luận" trên log thô chưa lọc:** Dù đạt 0 ALERT ở Kịch bản 2, Llama đẩy tới 89,4% số lô (1.257/1.406) sang UNKNOWN và chỉ khẳng định được 9,9% là NORMAL.
3. **Kiến trúc Hybrid cải thiện tính quyết đoán và giảm báo nhầm cho Qwen:** Tỷ lệ xác nhận NORMAL tăng từ 53,6% lên 61,7%, UNKNOWN giảm từ 33,0% xuống 26,2%, và vòng thẩm định 2 chặn thêm 9 lô báo nhầm (đưa FPR xuống 6,19% ngay cả khi chưa lọc các sự kiện nhiễu 5379/4907).
4. **Trích xuất bằng chứng và giải thích chi tiết:** Qwen trích được mã EventRef, ánh xạ kỹ thuật MITRE ATT&CK và trình bày lập luận chi tiết (chủ yếu bằng tiếng Việt) giúp dễ đọc trên Telegram và Dashboard (tuy nhiên với mô hình 3B vẫn có một số lô dài bị trôi ngôn ngữ sang tiếng Anh hoặc tiếng Trung như thấy ở Hình 10 và Hình 11 - sẽ khắc phục ở bước fine-tune). Llama 3.2 3B được giữ lại làm mô hình đối chứng / quét nhanh (Fast-Triage) nhờ tốc độ 4,62 giây/lô.

### 3.4. Nâng cấp giao diện Web SOC Dashboard

Giao diện quản trị Web SOC được tách gọn thành 4 tệp frontend (`web/frontend/index.html`, `css/style.css`, `js/app.js`, `js/mock-data.js`) và cập nhật backend `web/backend/siem.py` (mount thư mục tĩnh `/css`, `/js`, `/static`). Các chức năng hoàn thiện gồm: chế độ Sáng/Tối (Light/Dark Mode), trang tổng quan, danh sách cảnh báo kèm kỹ thuật MITRE và nguồn quyết định, tra cứu Windows Event Log, danh sách máy trạm (Endpoints), Live Terminal của server và chế độ dữ liệu mẫu (Mock Data) phục vụ kiểm thử giao diện.

![Hình 14](images/hinh14.png)
*Hình 14: Trang tổng quan SOC Dashboard ở chế độ sáng (Light Mode).*

![Hình 15](images/hinh15.png)
*Hình 15: Trang tổng quan SOC Dashboard ở chế độ tối (Dark Mode).*

![Hình 16](images/hinh16.png)
*Hình 16: Danh sách cảnh báo an ninh hiển thị kỹ thuật MITRE ATT&CK, phán quyết và nguồn quyết định (RULE, RULE+AI, AI).*

![Hình 17](images/hinh17.png)
*Hình 17: Giao diện tra cứu và lọc Windows Event Log theo kênh log, Event ID và từ khoá.*

![Hình 18](images/hinh18.png)
*Hình 18: Danh sách máy trạm (Endpoints) kết nối về server.*

![Hình 19](images/hinh19.png)
*Hình 19: Terminal trực tiếp (Live Console) theo dõi nhật ký vận hành của server Uvicorn/FastAPI.*

![Hình 20](images/hinh20.png)
*Hình 20: Chế độ Mock Data hiển thị dữ liệu mẫu để kiểm thử giao diện (các con số trên màn hình không phải số đo thực tế).*

![Hình 21](images/hinh21.png)
*Hình 21: Giao diện tài liệu API Swagger UI (`/docs`) của server FastAPI (`app/app.py`) hiển thị các endpoint `/analyze`, `/health`, `/cases`, `/ingest`.*

---

## 4. Tổng kết nhóm, hạn chế và kế hoạch tuần 8

### 4.1. Thống nhất lựa chọn mô hình từ hai hướng đánh giá

Kết quả hai phần cho thấy sự nhạy cảm khác nhau của hai mô hình theo đầu vào:

- Khi đi đúng pipeline 12 Event ID đã lọc nhiễu (mục 2.1), cả hai mô hình đều kiểm soát báo nhầm tốt hơn hẳn DeepBlueCLI và Hayabusa; Llama 3.2 3B thậm chí nhỉnh hơn nhẹ về F1 (0,867 so với 0,774) và chỉ có 6/107 (5,6%) cửa sổ UNKNOWN.
- Khi đầu vào chứa nhiều sự kiện nền hoặc mở rộng sang 25 Event ID (mục 2.2 và mục 3.1), Llama dễ rơi vào UNKNOWN (10/51 ở lượt 25/11; 89,4% ở quét 32.959 sự kiện) hoặc tăng báo nhầm (17/51 ở lượt 25/11), trong khi Qwen 2.5 3B kết hợp Hybrid vẫn giữ tỷ lệ kết luận NORMAL cao hơn và có độ nhạy tốt hơn trên benchmark 600 ca.

### 4.2. Hạn chế còn tồn tại

- Dữ liệu log bình thường mới thu từ 1 máy cá nhân và các lô quét 32.959 sự kiện chưa có nhãn thủ công từng lô; tập ca tấn công thật chấm điểm còn nhỏ (13–14 ca).
- Script chạy Kịch bản 2 (Hybrid) của Lâm chưa đưa lên repo; 4 lượt quét trên Kaggle mỗi cấu hình mới chạy 1 lần, phát sinh 10–84 lô ERROR (cắt JSON/timeout), cột thời gian trong CSV KB2 bị trống (" -> "), bộ lọc nhiễu trong `scan_windows_log.py` chưa khớp khoá CSV nên lọc 0 sự kiện, và cần đối soát lại định dạng file kết quả Llama KB3.
- Chưa đo lại trọn phiên độ trễ đầu cuối sau các bản sửa tuần 7 và chưa dọn thư mục Windows Log (~94,6 MB) cùng các file test nhỏ khỏi repo.

### 4.3. Kế hoạch tuần 8

- **Fine-tune QLoRA** (Qwen 2.5 3B và Llama 3.2 3B) trên Google Colab chỉ dùng phần dữ liệu trước 22/11 (sau khi chuẩn hoá ẩn danh các trường 5382, IpAddress, URL); giữ nguyên phần 22–24/11 để đánh giá cuối cùng (chạy lặp 3 lần).
- **Mở rộng dữ liệu kiểm thử:** Thu thêm log bình thường từ máy ảo lab / máy khác sau khi khoá prompt; đánh giá bổ sung trên phần EVTX-ATTACK-SAMPLES chưa dùng (chốt nhãn trước khi chạy).
- **Tối ưu pipeline quét và đồng bộ code:** Sửa khớp khoá lọc nhiễu trong `scan_windows_log.py`, đưa script Kịch bản 2 lên repo, thử nghiệm bộ lọc trước (`risk_score = 0`) để giảm tải GPU.
- **Hoàn tất vận hành và dọn repo:** Đo lại độ trễ đầu cuối và sinh lại `results/LATENCY_REPORT.md`, quay video demo toàn luồng Windows → Server → n8n → Telegram theo `QUY_TRINH_QUAY_DEMO.md`, dọn log thô/file thừa khỏi repo và bắt đầu tổng hợp số liệu báo cáo cuối kỳ.
