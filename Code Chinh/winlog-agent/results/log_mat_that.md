# Kết quả quét log máy thật (chạy trên Kaggle và Google Colab)

Quét log Windows thật từ 3 máy trạm bằng Qwen 2.5 3B và Llama 3.2 3B (Ollama, GPU Tesla T4). Tổng 4 bộ log, **149.363 sự kiện (5.742 lô)**.

**Đọc trước khi dùng số liệu:**
- Số liệu lấy từ 3 báo cáo cũ, chạy bằng code trước 05/12/2026, **chưa chạy lại với luật LOLBin và prompt mới**. Không so trực tiếp với bảng 600 ca.
- Các bộ log **chưa có nhãn từng ca**. "Báo động giả (FP)" là cảnh báo cuối cùng trên máy được coi là sạch, chưa có người kiểm lại từng lô. Vì vậy **không có Recall, Precision hay F1**, chỉ có số lô ALERT, tỉ lệ báo động giả (FPR) và độ đặc hiệu.
- Các bảng không liệt kê **lô ERROR** (JSON bị cắt hoặc quá thời gian chờ), nên NORMAL + UNKNOWN + ALERT có thể nhỏ hơn 100%. Số lô ERROR đếm từ CSV: NHAN-LAM Qwen 77 (KB3) / 84 (KB2), Llama 11 / 10; DENIA 212041 Qwen 21, Llama 1; DENIA 105824 Qwen 16, Llama 0; An Qwen 47, Llama 4.
- Đơn vị đánh giá là **lô** (nhóm sự kiện liên tiếp), không phải từng sự kiện.
- Chỉ số: **ALERT** = lô bị cảnh báo cuối cùng; **FPR** = ALERT trên máy sạch / tổng lô; **Specificity (TNR)** = 1 − FPR; **UNKNOWN** = mô hình không kết luận (không tính là cảnh báo); **Vòng 2** = bước thẩm định lại cảnh báo; **ReAct** = tự gọi công cụ get_process_tree / get_logon_history / lookup_mitre_technique để hạ cảnh báo.

## 1. Tổng quan 3 máy

| Máy / bộ log | Thời gian log | Sự kiện | Lô | Nền tảng | Kịch bản |
| :--- | :--- | :---: | :---: | :--- | :--- |
| NHAN-LAM-LAPTOP (`NHAN-LAM-LAPTOP_20261124_193235`) | đến 24/11/2026 | 32.959 | 1.406 (Kịch bản 3: 1.309) | Kaggle, 1 × Tesla T4 16 GB | Kịch bản 2 (Hybrid) và Kịch bản 3 (thuần AI) |
| DENIA (`DENIA_20261127_212041`) | 23–27/11/2026 | 36.086 | 1.309 | Kaggle, 2 × Tesla T4 (cổng 11434 và 11435) | Kịch bản 2 |
| DENIA (`DENIA_20261128_105824`) | 19–28/11/2026 | 44.560 | 1.867 | Kaggle, 2 × Tesla T4 | Kịch bản 2 |
| An (`An_Windows_Log_20261127_201830`, máy `DESKTOP-211A9TS`) | đến 27/11/2026 | 35.758 | 1.160 | Google Colab Pro, 1 × Tesla T4 16 GB | Kịch bản 2 + ReAct, so với DeepBlueCLI và Rule-Only |

- Kịch bản 2 = luật tương quan MITRE ATT&CK + AI + thẩm định vòng 2. Kịch bản 3 = chỉ AI, không luật.
- NHAN-LAM là máy cá nhân văn phòng; DENIA từng chạy bài thực hành an ninh và mở SMB/NTLM; An là máy trạm thường.

## 2. NHAN-LAM-LAPTOP (Kaggle, 32.959 sự kiện)

| Chỉ số | Qwen, KB3 (AI) | Qwen, KB2 (Hybrid) | Llama, KB3 (AI) | Llama, KB2 (Hybrid) |
| :--- | :---: | :---: | :---: | :---: |
| Số lô | 1.309 | 1.406 | 1.309 | 1.406 |
| NORMAL | 702 (53,6%) | 867 (61,7%) | 138 (10,5%) | 139 (9,9%) |
| UNKNOWN | 432 (33,0%) | 368 (26,2%) | 1.159 (88,5%) | 1.257 (89,4%) |
| Luật cứng bắt | – | 0 lô | – | 0 lô |
| Báo động giả bị Vòng 2 chặn | – | 9 | – | 2 (#785, #1177) |
| **ALERT cuối (FP)** | **98** | **87** | **1** (lô #730) | **0** |
| **FPR** | **7,49%** | **6,19%** | **0,08%** | **0,00%** |
| **Specificity** | **92,51%** | **93,81%** | **99,92%** | **100%** |
| Tổng thời gian | 02:57:26 | 03:10:48 | 01:46:15 | 01:48:14 |
| Giây / lô | 8,13 | 8,14 | 4,87 | 4,62 |
| Thông lượng (sự kiện/giây) | 3,09 | 2,88 | 5,17 | 5,07 |

Máy này là máy văn phòng, luật cứng không bắt lô nào, nên toàn bộ ALERT được coi là báo động giả.

## 3. DENIA (Kaggle, 2 × Tesla T4, Kịch bản 2)

| Chỉ số | 212041 (7 ngày), Llama | 212041, Qwen | 105824 (toàn bộ), Llama | 105824, Qwen |
| :--- | :---: | :---: | :---: | :---: |
| Sự kiện / lô | 36.086 / 1.309 | 36.086 / 1.309 | 44.560 / 1.867 | 44.560 / 1.867 |
| NORMAL | 176 (13,45%) | 694 (53,02%) | 463 (24,80%) | 1.225 (65,61%) |
| UNKNOWN | 1.129 (86,25%) | 337 (25,74%) | 1.393 (74,61%) | 292 (15,64%) |
| Luật cứng bắt | 0 | 0 | 5 | 5 |
| Báo động giả bị Vòng 2 chặn | 87 | 7 | 106 | 6 |
| Vòng 2 giữ ALERT | 3 | 257 | 6 (+5 luật = 11) | 329 (+5 = 334) |
| **ALERT cuối** | **3 (0,23%)** | **257 (19,63%)** | **11 (0,59%)** | **334 (17,89%)** |
| Tổng thời gian | 01:58:32 | 04:17:34 | 02:55:51 | 05:46:36 |
| Giây / lô | 5,43 | 11,81 | 5,65 | 11,14 |
| Thông lượng (sự kiện/giây) | 5,07 | 2,33 | 4,22 | 2,14 |

Phần lớn ALERT của DENIA **chưa được kiểm tay**: máy này có hành vi thật (chạy bài thực hành, đăng nhập thất bại hàng loạt), nên tỉ lệ ALERT ở đây không phải FPR. Các phát hiện đã đối chiếu với nội dung file:
- **5 lô do luật cứng bắt (chỉ ở bộ 105824, đêm 19–20/11/2026, cả hai mô hình cùng bắt, 0,02 giây/lô):**
  - Lô #350: `Set-MpPreference -DisableRealtimeMonitoring $true` và `-DisableBehaviorMonitoring $true` (T1562.001).
  - Lô #357, #358: tạo script trong `Temp`, `scp` sang máy `win2`, `ssh` tạo Scheduled Task `LeakTest` chạy PowerShell `-ExecutionPolicy Bypass` (T1053.005).
  - Lô #424, #470: script phân tích mẫu `mau_bai1b.exe` chứa chuỗi API C2.
- **Nhiều đợt đăng nhập thất bại (Event 4625, LogonType 3, T1110)** vào `ADMIN` và `ADMINISTRATOR`, cả hai mô hình đều cảnh báo; ví dụ lô #1724 có 13 lần liên tiếp vào `ADMINISTRATOR`.
- Vòng 2 chặn 87 lô cho Llama ở bộ 212041, còn lại đúng 3 lô có chuỗi 4625.

## 4. An (Google Colab Pro, Tesla T4, 35.758 sự kiện, 1.160 lô)

| Chỉ số | Qwen + ReAct | Llama + ReAct | DeepBlueCLI (regex) | Rule-Only |
| :--- | :---: | :---: | :---: | :---: |
| NORMAL | 571 (49,22%) | 110 (9,48%) | 1.132 (97,59%) | 1.160 (100%) |
| UNKNOWN | 539 (46,47%) | 1.046 (90,17%) | 0 | 0 |
| Luật cứng bắt | 0 | 0 | – | 0 |
| Lô nghi vấn vào ReAct | 21 | 3 | – | – |
| ReAct hạ cảnh báo | 18 / 21 (85,7%) | 3 / 3 (100%) | – | – |
| **ALERT cuối (FP)** | **3 (0,26%)** | **0** | **28 (2,41%)** | **0** |
| **Specificity** | **99,74%** | **100%** | **97,59%** | **100%** |
| Tổng thời gian | 03:02:28 | 01:32:15 | 1,472 giây (CPU) | 0,251 giây (CPU) |
| Giây / lô | 9,44 | 4,77 | 0,0013 | 0,0002 |

3 lô Qwen giữ ALERT: lô #253 (chuỗi đăng nhập kèm đặc quyền quản trị cao), lô #445 (hàng loạt `Enumerate Credentials`, Event 5379), lô #730 (`SeAssignPrimaryTokenPrivilege` liên tiếp). Chưa có người xác nhận đây là tấn công hay hoạt động bình thường.

## 5. So sánh và nhận xét

| Qwen 2.5 3B | NHAN-LAM (Hybrid) | DENIA (Hybrid) | An (Hybrid + ReAct) |
| :--- | :---: | :---: | :---: |
| ALERT cuối / số lô | 6,19% | 17,89–19,63% | **0,26%** |

- Luật cứng chỉ kích hoạt ở DENIA (5 lô, đúng hành vi tắt Defender / Scheduled Task); hai máy còn lại không có lô nào.
- Qwen cảnh báo nhiều hơn Llama rõ rệt ở DENIA (17,9–19,6% so với 0,2–0,6%). Llama trả UNKNOWN cho 75–90% số lô, tức là phần lớn không kết luận chứ không hẳn chính xác hơn.
- Máy An thấp nhất (0,26%) và có ReAct, nhưng đây là so sánh giữa **các máy khác nhau**. Chưa chạy ReAct và không-ReAct trên cùng một bộ log, nên chưa kết luận được ReAct là nguyên nhân.
- Máy An có 3 lô Qwen giữ ALERT so với 28 lô của DeepBlueCLI, nhưng DeepBlueCLI ở đây là bản gốc chạy trên cùng log, còn "báo động giả" cũng chưa được xác minh bằng tay.
- Thời gian khác nhau do nền tảng (1 hay 2 GPU) và mô hình: Qwen 8–12 giây/lô, Llama 4,6–5,7 giây/lô.

## 6. File nguồn trong repo

| Máy | Báo cáo | File kết quả từng lô |
| :--- | :--- | :--- |
| NHAN-LAM | `28112026/huong_dan_viet_report_tuan_7.md` | `results/scan_hybrid_qwen_NHL_26112026.csv`, `scan_hybrid_llama_NHL_26112026.csv`, `scan_windows_log_*_NHL_26112026.csv` |
| DENIA | `results/BAO_CAO_KET_QUA_QUET_LOG_DENIA_80K_EVENTS.md` | `results/scan_hybrid_DENIA_20261127_212041_*.csv`, `scan_hybrid_DENIA_20261128_105824_*.csv` |
| An | `results/BAO_CAO_KET_QUA_AN_WINDOWS_LOG_REACT_35K.md` | `results/scan_hybrid_An_Windows_Log_20261127_201830_*.csv` |
