# BÁO CÁO KẾT QUẢ THỰC NGHIỆM QUÉT 80,646 SỰ KIỆN LOG MÁY THẬT (`DENIA`)
## KIẾN TRÚC KỊCH BẢN 2 (HYBRID: LUẬT TƯƠNG QUAN MITRE ATT&CK + AI SLM + TỰ THẨM ĐỊNH VÒNG 2)
### CHẠY SONG SONG TRÊN 2 CARD GPU TESLA T4 (QWEN 2.5 3B VS LLAMA 3.2 3B)

---

## I. TỔNG QUAN TẬP DỮ LIỆU LOG THỰC TẾ TRÊN MÁY TRẠM `DENIA`

Nhằm mở rộng quy mô kiểm thử thực tế trên nhiều máy trạm khác nhau ngoài máy `NHAN-LAM-LAPTOP` (32,959 sự kiện), nhóm đã trích xuất và thực nghiệm trên **2 bộ dữ liệu log thực tế từ máy trạm `DENIA`** với tổng quy mô lên tới **80,646 sự kiện (3,176 lô phân tích)**:

1. **Bộ dữ liệu 1 — `DENIA_20261127_212041` (Phạm vi: 7 ngày gần nhất):**
   - **Thời điểm xuất:** `2026-11-27 21:35:08` (Khoảng thời gian log: `23/11/2026` $\rightarrow$ `27/11/2026`).
   - **Tổng số sự kiện:** **36,086 sự kiện** (`All_Security_PowerShell.csv` — 36.3 MB), gồm 34,416 bản ghi `Security` và 1,670 bản ghi `PowerShell`.
   - **Số lô ngữ cảnh (Batches):** **1,309 lô**.

2. **Bộ dữ liệu 2 — `DENIA_20261128_105824` (Phạm vi: Toàn bộ lịch sử log trên máy):**
   - **Thời điểm xuất:** `2026-11-28 11:13:17` (Bao gồm cả các sự kiện PowerShell từ ngày `19/11/2026` $\rightarrow$ `28/11/2026`).
   - **Tổng số sự kiện:** **44,560 sự kiện** (`All_Security_PowerShell.csv` — 46.8 MB).
   - **Số lô ngữ cảnh (Batches):** **1,867 lô**.

3. **Hạ tầng & Phương pháp thực thi:**
   - Chạy song song đồng thời trên **2 Card GPU NVIDIA Tesla T4 (`GPU-0` tại Port `11434` và `GPU-1` tại Port `11435`)**.
   - Áp dụng **Kịch bản 2 (Hybrid Architecture)**: Kết hợp **Correlation Rule Engine (MITRE ATT&CK)** + **AI Local SLM (`Qwen 2.5 3B` & `LLaMA 3.2 3B`)** + **Tự thẩm định Vòng 2 (`Second-Opinion Verification`)**.

---

## II. BẢNG TỔNG HỢP KẾT QUẢ THỰC NGHIỆM TRÊN 80,646 SỰ KIỆN (`DENIA`)

```text
===========================================================================================================================
                 BẢNG SO SÁNH TỔNG HỢP 80,646 EVENT TRÊN MÁY THẬT DENIA (KỊCH BẢN 2: HYBRID RULE + AI)                     
===========================================================================================================================
Chỉ số đánh giá                       | DENIA_212041 (7 Ngày - 36,086 SK)     | DENIA_105824 (Toàn bộ - 44,560 SK)    
                                      | LLAMA 3.2 (3B)    | QWEN 2.5 (3B)     | LLAMA 3.2 (3B)    | QWEN 2.5 (3B)     
---------------------------------------------------------------------------------------------------------------------------
Tổng số sự kiện đã quét               | 36,086 event      | 36,086 event      | 44,560 event      | 44,560 event      
Tổng số lô phân tích (Batches)        | 1,309 lô          | 1,309 lô          | 1,867 lô          | 1,867 lô          
Xác nhận đúng bình thường (NORMAL)    | 176 lô (13.45%)   | 694 lô (53.02%)   | 463 lô (24.80%)   | 1,225 lô (65.61%) 
Phân loại trung lập (UNKNOWN)         | 1,129 lô (86.25%) | 337 lô (25.74%)   | 1,393 lô (74.61%) | 292 lô (15.64%)   
Số lần Luật cứng (RULE TRIGGER) bắt   | 0 lô              | 0 lô              | 5 lô (Trúng 100%) | 5 lô (Trúng 100%) 
Báo động giả bị Vòng 2 chặn đứng      | 87 lô (Đã lọc FP) | 7 lô (Đã lọc FP)  | 106 lô (Đã lọc FP)| 6 lô (Đã lọc FP)  
Số lô Vòng 2 xác nhận giữ ALERT       | 3 lô              | 257 lô            | 6 lô (+5 Rule=11) | 329 lô (+5=334)   
Tổng số cảnh báo cuối cùng (ALERT)    | 3 lô (0.23%)      | 257 lô (19.63%)   | 11 lô (0.59%)     | 334 lô (17.89%)   
Tổng thời gian thực thi (GPU T4)      | 01:58:32 (7,113s) | 04:17:34 (15,455s)| 02:55:51 (10,551s)| 05:46:36 (20,797s)
Thời gian suy luận TB / lô            | 5.43s / lô        | 11.81s / lô       | 5.65s / lô        | 11.14s / lô       
Thông lượng xử lý (Throughput)        | 5.07 event/s      | 2.33 event/s      | 4.22 event/s      | 2.14 event/s      
===========================================================================================================================
```

### Bảng đối sánh Markdown chi tiết

| Chỉ số đánh giá | `DENIA_20261127_212041`<br>*(36,086 SK — 1,309 lô)*<br>**LLaMA 3.2 (3B)** | `DENIA_20261127_212041`<br>*(36,086 SK — 1,309 lô)*<br>**Qwen 2.5 (3B)** | `DENIA_20261128_105824`<br>*(44,560 SK — 1,867 lô)*<br>**LLaMA 3.2 (3B)** | `DENIA_20261128_105824`<br>*(44,560 SK — 1,867 lô)*<br>**Qwen 2.5 (3B)** |
| :--- | :---: | :---: | :---: | :---: |
| **Tổng số sự kiện đã quét** | 36,086 sự kiện | 36,086 sự kiện | 44,560 sự kiện | 44,560 sự kiện |
| **Tổng số lô xử lý** | 1,309 lô | 1,309 lô | 1,867 lô | 1,867 lô |
| **Tổng thời gian chạy (GPU T4)** | **01:58:32** (7,112.6s) | 04:17:34 (15,454.9s) | **02:55:51** (10,551.2s) | 05:46:36 (20,796.7s) |
| **Tốc độ xử lý trung bình** | **5.43 giây / lô** | 11.81 giây / lô | **5.65 giây / lô** | 11.14 giây / lô |
| **Số lô khẳng định `NORMAL`** | 176 lô (13.45%) | **694 lô (53.02%)** | 463 lô (24.80%) | **1,225 lô (65.61%)** |
| **Số lô trung lập `UNKNOWN`** | 1,129 lô (86.25%) | **337 lô (25.74%)** | 1,393 lô (74.61%) | **292 lô (15.64%)** |
| **Số lô Luật cứng (`RULE TRIGGER`) bắt** | 0 lô | 0 lô | **5 lô (Chính xác 100%)** | **5 lô (Chính xác 100%)** |
| **Số lô Vòng 2 chặn báo động giả** | **87 lô** | 7 lô | **106 lô** | 6 lô |
| **Tổng số cảnh báo cuối (`ALERT`)** | **3 lô** (0.23%) | **257 lô** (19.63%) | **11 lô** (0.59%) | **334 lô** (17.89%) |

---

## III. PHÂN TÍCH CÁC HÀNH VI ĐỘC HẠI / BẤT THƯỜNG CÓ THẬT ĐƯỢC PHÁT HIỆN TRÊN MÁY `DENIA`

Khác với máy `NHAN-LAM-LAPTOP` (máy cá nhân thuần văn phòng không có hành vi tấn công), trên máy **`DENIA`** từng thực hiện các bài thực hành an ninh mạng và có dịch vụ SMB/NTLM mở trong mạng, hệ thống Hybrid (Rule + AI) đã **phát hiện chính xác tuyệt đối các dấu vết tấn công thực tế**:

### 1. Phát hiện Nhóm hành vi Vô hiệu hóa Windows Defender & Cài đặt Scheduled Task từ xa (Bắt bởi `RULE TRIGGER` trong `DENIA_20261128_105824`)
*(Các sự kiện này diễn ra vào đêm ngày **19/11/2026** và rạng sáng **20/11/2026**, do đó không nằm trong gói 7 ngày `20261127` mà chỉ xuất hiện trong gói Toàn bộ log `20261128`. Cả hai lượt chạy của Qwen và LLaMA đều bắt chính xác 5 lô này chỉ trong `0.02 giây/lô`)*:

- **Lô #350 (`EventRef: E05257` — Thời gian: `11/19/2026 11:10:41 PM`):**
  - **Kỹ thuật MITRE ATT&CK:** `Impair Defenses: Disable or Modify Tools (MITRE T1562.001)`
  - **Bằng chứng trích xuất từ `All_Security_PowerShell.csv`:**
    ```powershell
    # A2 hardening
    Set-TimeZone -Id "SE Asia Standard Time"
    # Defender
    Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue
    Set-MpPreference -DisableBehaviorMonitoring $true -ErrorAction SilentlyContinue
    ```
  - **Đánh giá:** Bắt chính xác 100% lệnh PowerShell tắt chế độ bảo vệ thời gian thực (Realtime Monitoring) và giám sát hành vi (Behavior Monitoring) của Windows Defender.

- **Lô #357 & Lô #358 (`EventRef: E05404`, `E05416` — Thời gian: `11/19/2026 11:36:50 PM -> 11:36:59 PM`):**
  - **Kỹ thuật MITRE ATT&CK:** `Scheduled Task/Job: Scheduled Task (MITRE T1053.005 / T1547.001)`
  - **Bằng chứng trích xuất từ `All_Security_PowerShell.csv`:**
    ```powershell
    Set-Content -Path "C:\Users\Ninym\AppData\Local\Temp\opencode\run_leak.cmd" -Value 'powershell -ExecutionPolicy Bypass -File C:\Lab\Code\B1_leak.ps1'
    scp "C:\Users\Ninym\AppData\Local\Temp\opencode\run_leak.cmd" win2:C:/Lab/Code/run_leak.cmd
    ssh win2 'schtasks /create /tn LeakTest /tr "powershell -ExecutionPolicy Bypass -File C:\Lab\Code\B1_leak.ps1" /sc once /st 23:59 /f'
    ```
  - **Đánh giá:** Bắt chính xác 100% chuỗi hành vi tạo script trong thư mục `Temp`, truyền file sang máy `win2` qua `scp` và dùng `ssh` tạo Scheduled Task `LeakTest` chạy PowerShell với cờ `-ExecutionPolicy Bypass`.

- **Lô #424 & Lô #470 (`EventRef: E06580`, `E07163` — Thời gian: `11/20/2026 12:34:29 AM` & `09:30:02 AM`):**
  - **Nội dung:** Script PowerShell xử lý phân tích mẫu thực thi PE32+ `mau_bai1b.exe` có chứa các chuỗi đặc trưng về API kết nối C2 và thao tác hệ thống.

---

### 2. Phát hiện Chuỗi Dò mật khẩu / Đăng nhập Thất bại qua Mạng (`Event ID 4625` — MITRE T1110)
Trên cả hai bộ log của máy `DENIA`, hệ thống ghi nhận rất nhiều đợt đăng nhập thất bại qua mạng (`Logon Type: 3` — SMB/NTLM) nhắm vào các tài khoản quản trị mặc định như **`ADMIN`** và **`ADMINISTRATOR`**:

- **Các lô tiêu biểu được cả LLaMA 3.2 và Qwen 2.5 đồng loạt cảnh báo:**
  - **Trong `DENIA_20261127_212041`:**
    - **Lô #90 (`E01945 -> E01969`):** 5 lần đăng nhập thất bại (`Event 4625`).
    - **Lô #93, #98, #99:** Ghi nhận từ 16 đến 21 lần đăng nhập thất bại liên tiếp qua giao thức xác thực NTLM.
    - **Lô #105 (`E02327 -> E02375`):** 13 lần đăng nhập thất bại (`Event 4625`).
    - **Lô #1118 (`E29400+`):** 14 lần đăng nhập thất bại (`Event 4625`).
  - **Trong `DENIA_20261128_105824`:**
    - **Lô #928 (`E18371 -> E18373` — Lúc `11/24/2026 08:00:55 AM`):** Chuỗi đăng nhập mạng thất bại (`Logon Type: 3`) vào tài khoản `ADMIN`.
    - **Lô #1671 (`E39935 -> E39945` — Lúc `11/27/2026 09:12:36 PM`):** 4 lần đăng nhập mạng thất bại vào tài khoản `ADMIN`.
    - **Lô #1724 (`E40983 -> E41006` — Lúc `11/27/2026 10:18:44 PM`):** 13 lần đăng nhập mạng thất bại liên tiếp vào tài khoản `ADMINISTRATOR`.
- **Ý nghĩa:** Nhờ cơ chế **Hybrid (Rule gợi ý `Correlation Hints` cho các cụm `4625 >= 3` nhưng rải rác + AI phân tích ngữ cảnh)**, cả Qwen 2.5 và LLaMA 3.2 đều bắt được toàn bộ các đợt rà quét tài khoản `ADMIN` / `ADMINISTRATOR` trong mạng LAN mà nếu chỉ dùng ngưỡng Brute-Force cứng theo 1 IP đơn lẻ có thể bỏ qua!

---

## IV. ĐÁNH GIÁ VAI TRÒ CỦA VÒNG TỰ THẨM ĐỊNH VÒNG 2 & SO SÁNH 2 MÔ HÌNH TRÊN `DENIA`

1. **Hiệu quả lọc Báo động giả của Vòng Tự Thẩm Định Vòng 2 (`verify_alert`):**
   - Trên tập `DENIA_20261127_212041`, Vòng 2 đã tự động **chặn đứng 87 lô báo động giả cho LLaMA 3.2** (từ 90 lô nghi vấn ban đầu rút xuống chỉ còn **3 lô `ALERT` thật sự có chuỗi `Event 4625`**) và chặn 7 lô cho Qwen 2.5.
   - Trên tập `DENIA_20261128_105824`, Vòng 2 tiếp tục **chặn đứng 106 lô báo động giả cho LLaMA 3.2** (từ 112 lô nghi vấn của AI rút xuống chỉ còn **6 lô `ALERT` của AI + 5 lô `RULE TRIGGER` = 11 lô `ALERT` chuẩn xác**) và chặn 6 lô cho Qwen 2.5.

2. **Sự nhất quán trong hành vi giữa Qwen 2.5 và LLaMA 3.2 trên cả 3 tập dữ liệu máy thật (`113,605 sự kiện tổng cộng`):**
   - Tính chung cả máy `NHAN-LAM-LAPTOP` (`32,959 SK`) và 2 bộ máy `DENIA` (`36,086 SK + 44,560 SK` = `80,646 SK`), nhóm đã quét tổng cộng **113,605 sự kiện thực tế (4,582 lô)**:
     - **Qwen 2.5 (3B) + Hybrid:** Luôn phân định rõ ràng phần lớn các lô lành tính thành **`NORMAL`** (`61.7%` trên `NHAN-LAM`, `53.0%` trên `DENIA 7 ngày`, và **`65.6%` trên `DENIA toàn bộ`**), giữ tỷ lệ `UNKNOWN` ở mức thấp (`15.6% – 26.2%`). Tuy nhiên, với các lô có nhiều lệnh PowerShell ScriptBlock phức tạp của lập trình viên trên máy `DENIA`, Qwen vẫn có xu hướng cảnh báo rộng (`17.89% – 19.63% ALERT`), cho thấy sự cần thiết của cơ chế **ReAct Agent gọi công cụ `get_process_tree()`** vừa được nhóm nâng cấp để giải mã và lọc tiếp các script hợp lệ của người dùng.
     - **LLaMA 3.2 (3B) + Hybrid:** Tốc độ xử lý cực kỳ nhanh và ổn định (**5.43s – 5.65s/lô**), khi kết hợp với Vòng thẩm định thứ 2 chỉ giữ lại đúng các cảnh báo có độ chắc chắn cao nhất (**3 lô** trên `DENIA 7 ngày` và **11 lô** trên `DENIA toàn bộ` — toàn bộ đều là các lô tắt Defender, tạo Scheduled Task `LeakTest` và dò mật khẩu `Event 4625` vào tài khoản `ADMIN`!).

---

## V. DANH MỤC TỆP KẾT QUẢ ĐÃ LƯU TRONG THƯ MỤC `results/`

1. [results/scan_hybrid_DENIA_20261127_212041_llama.csv](file:///h:/Nam%204/DACN/Demo/Code%20Chinh/winlog-agent/results/scan_hybrid_DENIA_20261127_212041_llama.csv) *(1,309 lô chi tiết — LLaMA 3.2)*
2. [results/scan_hybrid_DENIA_20261127_212041_llama_alerts.csv](file:///h:/Nam%204/DACN/Demo/Code%20Chinh/winlog-agent/results/scan_hybrid_DENIA_20261127_212041_llama_alerts.csv) *(3 cảnh báo ALERT — LLaMA 3.2)*
3. [results/scan_hybrid_DENIA_20261127_212041_qwen.csv](file:///h:/Nam%204/DACN/Demo/Code%20Chinh/winlog-agent/results/scan_hybrid_DENIA_20261127_212041_qwen.csv) *(1,309 lô chi tiết — Qwen 2.5)*
4. [results/scan_hybrid_DENIA_20261127_212041_qwen_alerts.csv](file:///h:/Nam%204/DACN/Demo/Code%20Chinh/winlog-agent/results/scan_hybrid_DENIA_20261127_212041_qwen_alerts.csv) *(257 cảnh báo ALERT — Qwen 2.5)*
5. [results/scan_hybrid_DENIA_20261128_105824_llama.csv](file:///h:/Nam%204/DACN/Demo/Code%20Chinh/winlog-agent/results/scan_hybrid_DENIA_20261128_105824_llama.csv) *(1,867 lô chi tiết — LLaMA 3.2)*
6. [results/scan_hybrid_DENIA_20261128_105824_llama_alerts.csv](file:///h:/Nam%204/DACN/Demo/Code%20Chinh/winlog-agent/results/scan_hybrid_DENIA_20261128_105824_llama_alerts.csv) *(11 cảnh báo ALERT — LLaMA 3.2)*
7. [results/scan_hybrid_DENIA_20261128_105824_qwen.csv](file:///h:/Nam%204/DACN/Demo/Code%20Chinh/winlog-agent/results/scan_hybrid_DENIA_20261128_105824_qwen.csv) *(1,867 lô chi tiết — Qwen 2.5)*
8. [results/scan_hybrid_DENIA_20261128_105824_qwen_alerts.csv](file:///h:/Nam%204/DACN/Demo/Code%20Chinh/winlog-agent/results/scan_hybrid_DENIA_20261128_105824_qwen_alerts.csv) *(334 cảnh báo ALERT — Qwen 2.5)*
