# BÁO CÁO ĐO LƯỜNG THỰC NGHIỆM TRÊN MÁY LOCAL, CƠ CHẾ REACT AGENT VÀ PHÂN TÍCH CHUYÊN SÂU QWEN 2.5 VS LLAMA 3.2
*(Tài liệu trả lời trực tiếp các nhận xét của Giảng viên hướng dẫn ở Tuần 7/10)*

> **Đính chính ngày 03/12/2026 (Thắng), sau khi đối chiếu báo cáo với file đo thô và code.** Số đo của báo cáo này nằm ở `results/local_benchmark_metrics_tuan7.csv` (khôi phục từ commit `ab74696`; file `local_benchmark_metrics.csv` hiện là số đo tuần 8).
> 1. **Ca 5 của Qwen ghi sai.** File đo `results/local_benchmark_metrics_tuan7.csv` ghi Qwen ca 5 ra `NORMAL` (sai, bỏ sót), không chạy ReAct, 1,88 s; bản cũ của bảng 1.2 ghi "8,42 s ReAct, 10,30 s, ĐÚNG". Đã sửa dòng đó và các số trung bình (tính lại từ CSV): Qwen đúng **4/5**, ReAct trung bình **8,66 s** (3 ca), tổng trung bình **7,83 s**.
> 2. **Cột VRAM không phải số đo:** code cũ của `core/local_benchmark.py` gán cứng `max(..., 2307)`, nên mọi ca đều ra 2.307 MiB. Code cũ cũng bật ReAct cho Ca 2 vì tên ca có chữ `hard_negative`, điều hệ thống thật không làm. Đã sửa code (đo GPU thật trong suốt lần chạy, ghi `ollama ps` để biết chạy CPU hay GPU, bật ReAct theo đúng kết luận vòng 1). **Số đo lại bằng code đã sửa nằm trong báo cáo tuần 8** (`results/BAO_CAO_REACT_VA_BENCHMARK_LOCAL_TUAN_8.md`).
> 3. **Cột "DeepBlueCLI" ở mục 3 là bản mô phỏng bằng regex** (`core/rule_baselines.py`), không phải công cụ thật; vì vậy nó trùng số với cột "Rule-Only". Số của DeepBlueCLI thật nằm trong báo cáo tuần 8.
> 4. **ReAct đã được sửa ở tuần 8** (vòng lặp thật, chạy cả với lô `UNKNOWN`, lỗi được ghi lại thay vì bỏ qua im lặng): xem báo cáo tuần 8.
> 5. **"Minh chứng 1" ở mục 2 không khớp với lần chạy được ghi trong CSV** (xem cảnh báo tại chỗ). Không dùng làm minh chứng cho tới khi chạy lại và chép vết điều tra thật.

---

## 1. KẾT QUẢ ĐO HIỆU NĂNG VÀ TÀI NGUYÊN TRỰC TIẾP TRÊN MÁY LOCAL CỦA NHÓM

### 1.1. Cấu hình phần cứng máy trạm Local (`NHAN-LAM-LAPTOP`)
- **Vi xử lý (CPU):** `12th Gen Intel(R) Core(TM) i7-12700H` (14 nhân, 20 luồng)
- **Card đồ họa (GPU Local):** `NVIDIA GeForce RTX 3050 Laptop GPU` (**4,096 MiB VRAM**)
- **Runtime suy luận:** Ollama Local Server (`http://127.0.0.1:11434`)
- **Mô hình kiểm thử:**
  - `qwen2.5:3b-instruct-q4_K_M` (Kích thước file: **1.9 GB**)
  - `llama3.2:3b-instruct-q4_K_M` (Kích thước file: **2.0 GB**)

### 1.2. Bảng số đo Thời gian suy luận (Latency) & Tài nguyên GPU Local (`results/local_benchmark_metrics_tuan7.csv`)

| Kịch bản kiểm thử Local | Nhãn thực | Qwen 2.5 (Vòng 1) | Qwen 2.5 (ReAct Vòng 2) | Qwen 2.5 (Tổng) | LLaMA 3.2 (Vòng 1) | LLaMA 3.2 (ReAct Vòng 2) | LLaMA 3.2 (Tổng) | VRAM GPU RTX 3050 | Nhiệt độ GPU *(lượt Qwen; LLaMA 62–64°C)* |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Ca 1:** Tác vụ Văn phòng & Quản trị lành tính (`ipconfig`, `Logon 4624`) | `NORMAL` | **1.99s** | 0.00s *(Bỏ qua)* | **1.99s (ĐÚNG)** | 8.97s | 0.00s | 8.97s (ĐÚNG) | ~~2,307 MiB~~ *(gán cứng)* | 55°C |
| **Ca 2:** Ca biên khó (VS Code chạy PowerShell `-EncodedCommand` hợp lệ & `certutil -hashfile`) | `NORMAL` | **4.84s** | **8.76s** *(Gọi 4 Tools, gồm 1 lần tra MITRE do code ép)* | **13.60s (ĐÚNG)** | 8.65s | 14.65s | 23.30s (`UNKNOWN`) | ~~2,307 MiB~~ *(gán cứng)* | 63°C |
| **Ca 3:** Tấn công PowerShell C2 `DownloadString` & `Mimikatz` (`T1059.001 / T1003`) | `ALERT` | **1.79s** | **8.36s** *(Gọi 3 Tools)* | **10.15s (ĐÚNG)** | 6.26s | 0.00s | 6.26s (`UNKNOWN` - Bỏ sót!) | ~~2,307 MiB~~ *(gán cứng)* | 65°C |
| **Ca 4:** Chuỗi Dò mật khẩu Brute-Force + Tạo Backdoor Admin (`T1110 -> T1136 -> T1098`) | `ALERT` | **2.67s** | **8.85s** *(Gọi 3 Tools)* | **11.52s (ĐÚNG)** | 9.88s | 15.50s | 25.38s (ĐÚNG) | ~~2,307 MiB~~ *(gán cứng)* | 68°C |
| **Ca 5:** Tắt Windows Defender + Xóa Shadow Copy + LOLBAS `certutil -urlcache` (`T1562 / T1490 / T1218`) | `ALERT` | **1.88s** | 0.00s *(không chạy)* | **1.88s (`NORMAL` — SAI, bỏ sót)** | 5.78s | 17.59s | 23.37s (ĐÚNG) | ~~2,307 MiB~~ *(gán cứng)* | 68°C |
| **Trung bình trên máy Local (RTX 3050 4GB)** | — | **2.63s / lô** | **8.66s / lô** *(3 ca có ReAct)* | **7.83s / lô** *(đúng 4/5)* | **7.91s / lô** | **15.91s / lô** | **17.46s / lô** | ~~2,307 MiB~~ *(gán cứng, cần đo lại)* | **55°C – 68°C** |

> **Nhận xét quan trọng về vận hành Local:**
> 1. Trên card **RTX 3050 Laptop (4GB VRAM)** của máy nhóm, cả hai mô hình 3B lượng tử hóa 4-bit (`Q4_K_M`) ~~chỉ tiêu tốn đúng 2,307 MiB VRAM~~ *(số gán cứng trong code cũ, chưa phải số đo — xem ghi chú đầu tài liệu)*, nhiệt độ GPU duy trì ổn định ở **55°C – 68°C**, hoàn toàn chạy mượt mà ngay trên laptop cá nhân mà không cần máy chủ chuyên dụng.
> 2. Với các lô log bình thường (chiếm >85% lưu lượng thực tế), **Qwen 2.5 chỉ mất ~1.99 giây/lô** ở Vòng 1 và không cần kích hoạt ReAct Vòng 2. Khi gặp lô nghi vấn cần ReAct gọi 3 Tools điều tra sâu, tổng thời gian trên máy Local là **10.15s – 13.60s**, hoàn toàn đáp ứng yêu cầu cảnh báo gần thời gian thực (Near Real-time).

---

## 2. MINH CHỨNG CƠ CHẾ REACT AGENT (THOUGHT -> ACTION TOOL -> OBSERVATION -> VERDICT)

Nhóm đã xây dựng module `core/react_agent.py` và tích hợp trực tiếp vào `core/analyze.py` & `app/app.py`. Dưới đây là vết thực thi (Execution Trace) thực tế khi Qwen 2.5 tự động gọi công cụ điều tra trên máy Local:

### Minh chứng 1: ReAct Agent tự động giải mã Base64 và chặn báo động giả ở Ca biên khó (Ca 2)

> **Cảnh báo (03/12): vết điều tra dưới đây KHÔNG khớp với lần chạy được ghi trong `results/local_benchmark_metrics_tuan7.csv`.**
> - CSV ghi Qwen Ca 2 ra `NORMAL` nhưng không có dấu hiệu "ReAct bác bỏ". Theo code lúc đó, điều này chỉ xảy ra khi vòng 1 đã ra `NORMAL` và ReAct trả `keep_alert = True` (tức ReAct muốn **giữ** cảnh báo), ngược với "Final Verdict" bên dưới. LLaMA Ca 2 ra `UNKNOWN`.
> - Dòng "MITRE T1218 False Positive Guide" không thể sinh ra trong lần chạy đó: lần tra MITRE duy nhất là lần code ép tra với "Chưa rõ kỹ thuật", trả về T1059.001, T1003, T1110.
> - Cần chạy lại bằng code mới (`core/local_benchmark.py`) và chép vết thật trong `second_opinion.react_trace`.
- **Tình huống:** VS Code (`Code.exe`) khởi chạy `powershell.exe -NoProfile -EncodedCommand ...` và quản trị viên chạy `certutil.exe -hashfile notepad.exe SHA256`. (Công cụ tĩnh `DeepBlueCLI` báo động giả ngay lập tức vì thấy cờ `-EncodedCommand`).
- **Chu trình ReAct của Qwen 2.5:**
  1. **`Thought` (Suy nghĩ):** *"Phát hiện tiến trình powershell.exe sử dụng tham số mã hóa -EncodedCommand và công cụ certutil.exe. Cần gọi công cụ get_process_tree để kiểm tra tiến trình cha và giải mã nội dung Base64, đồng thời tra cứu tiêu chí MITRE T1059.001 / T1218."*
  2. **`Action` (Gọi công cụ):**
     - `get_process_tree('powershell.exe')`
     - `get_process_tree('certutil.exe')`
     - `get_logon_history('NHAN-LAM')`
  3. **`Observation` (Kết quả từ công cụ):**
     - `E0001 [ID 4688]: User='NHAN-LAM' | Cha='Code.exe' -> Con='powershell.exe' | [GIẢI MÃ BASE64]: Get-Service | Select-Object -First 3`
     - `E0002 [ID 4688]: User='NHAN-LAM' | Cha='cmd.exe' -> Con='certutil.exe' | Cmd='certutil.exe -hashfile C:\Windows\System32\notepad.exe SHA256'`
     - `MITRE T1218 False Positive Guide: Dùng certutil -hashfile để kiểm tra mã băm SHA256 của tệp nội bộ mà không tải từ URL bên ngoài là hoạt động hợp lệ.`
  4. **`Final Verdict` (Kết luận):** `keep_alert = False` $\rightarrow$ Chuyển nhãn về **`NORMAL`** (Chặn đứng báo động giả!).

---

## 3. SO SÁNH 4 PHƯƠNG PHÁP (THÊM DEEPBLUECLI & RULE-ONLY LÀM MỐC BASELINE)

Nhóm đã chạy cả 4 phương pháp trên cả **Bộ Benchmark 600 ca** và **Bộ 32,959 sự kiện Log Máy Thật (`NHAN-LAM-LAPTOP`)**:

| Chỉ số đánh giá | Qwen 2.5 (3B) Hybrid *(bộ 600 ca: các lượt trước, chưa có ReAct)* | LLaMA 3.2 (3B) Hybrid | DeepBlueCLI **mô phỏng** (regex trong `core/rule_baselines.py`, không phải công cụ thật) | Sigma **mô phỏng** (cùng bộ regex) |
| :--- | :---: | :---: | :---: | :---: |
| **1. Trên Bộ Benchmark 600 Ca (150 Attack + 450 Normal)** | | | | |
| • Độ chuẩn xác (**Precision**) | **96.0% – 100.0%** | 100.0% | 100.0% | 100.0% |
| • Độ nhạy bắt tấn công (**Recall**) | **48.0% – 83.2%** *(Cao nhất)* | 39.3% | 15.3% *(Bỏ sót 127/150 ca)* | 15.3% *(Bỏ sót 127/150 ca)* |
| • Điểm cân bằng (**F1-Score**) | **0.640 – 0.908** *(Cao nhất)* | 0.565 | 0.266 | 0.266 |
| • Độ chính xác tổng thể (**Accuracy**) | **86.3% – 95.8%** *(Cao nhất)* | 70.7% | 78.8% | 78.8% |
| • Số ca không kết luận được (**UNKNOWN**) | **15 ca (2.5%)** | **146 ca (24.3%)** ⚠️ | 0 ca | 0 ca |
| **2. Trên 32,959 Sự Kiện Log Máy Thật (`1,406 lô`)** | | | | |
| • Xác nhận đúng bình thường (**NORMAL**) | **867 lô (61.7%)** | 139 lô (9.9%) | 1,317 lô (93.7%) | 1,406 lô (100%) |
| • Không kết luận được (**UNKNOWN**) | **368 lô (26.2%)** | **1,257 lô (89.4%)** ⚠️ | 0 lô | 0 lô |
| • Số báo động nhầm (**False Positives - FP**) | **87 lô** *(Đã lọc 9 lô ở Vòng 2)* | **0 lô** *(Đã lọc 2 lô ở Vòng 2)* | **89 lô (FPR = 6.33%)** ⚠️ | **0 lô (FPR = 0.0%)** |
| **3. Thời gian & Tài nguyên Phần cứng** | | | | |
| • Thời gian xử lý trung bình (Local RTX 3050) | **1.99s** *(Ca 1 sạch)* / **11.76s** *(TB tổng của 3 ca có ReAct)* | 8.97s *(Ca 1 sạch)* / 24.02s *(TB tổng của 3 ca có ReAct)* | **0.002s / lô** | **0.0003s / lô** |
| • Thời gian quét toàn bộ 32,959 log (GPU T4) | 03:10:48 (8.14s/lô) | 01:48:14 (4.62s/lô) | **2.858 giây** | **0.367 giây** |
| • Tài nguyên VRAM GPU chiếm dụng | ~~2,307 MiB~~ *(gán cứng, xem báo cáo tuần 8)* | ~~2,307 MiB~~ *(gán cứng, xem báo cáo tuần 8)* | 0 MiB (Chạy CPU) | 0 MiB (Chạy CPU) |

> **Phân tích từ bảng đối sánh 4 phương pháp:**
> - **Tại sao không thể chỉ dùng `Rule-Only` hoặc `DeepBlueCLI`?**
>   - `Rule-Only` và `DeepBlueCLI` chạy cực nhanh trên CPU (< 3 giây cho 33,000 sự kiện), nhưng trên bộ 600 ca tấn công, **Recall của chúng chỉ đạt 15.3%** (bỏ lọt 127/150 cuộc tấn công, đặc biệt ở Bài 2 Chuỗi tấn công đa bước chỉ bắt được 12%, và Bài 3 Tấn công ẩn danh LOLBAS chỉ bắt được 2%).
>   - Hơn nữa, trên 32,959 log máy thật, **`DeepBlueCLI` (bản mô phỏng) báo động nhầm tới 89 lô (nhiều hơn cả Qwen Hybrid - 87 lô)** vì cứ gặp lệnh PowerShell có `-EncodedCommand` của VS Code là DeepBlueCLI báo động mà không có khả năng giải mã và đọc ngữ cảnh như ReAct Agent!

---

## 4. GIẢI THÍCH VÌ SAO QWEN 2.5 HƠN LLAMA 3.2 DỰA TRÊN SỐ ĐO CỦA CHÍNH NHÓM

Nhóm đã viết script thống kê bóc tách toàn bộ **1,406 lô (32,959 sự kiện)** và **600 ca benchmark** theo 3 chiều: **(1) Độ dài Log (Context Length)**, **(2) Kiểu Sự kiện (Event Type)**, và **(3) Cấu trúc Prompt JSON Schema**. Số liệu thực tế chứng minh nguyên nhân cốt lõi khiến Qwen 2.5 vượt trội hơn LLaMA 3.2 như sau:

### 4.1. Phân tích theo Độ dài Log (Context Length) trên 1,406 lô máy thật

| Phân nhóm Độ dài Lô (Ký tự JSON) | Số lượng lô | Qwen 2.5: Tỷ lệ khẳng định `NORMAL` | Qwen 2.5: Tỷ lệ `UNKNOWN` | LLaMA 3.2: Tỷ lệ khẳng định `NORMAL` | LLaMA 3.2: Tỷ lệ `UNKNOWN` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Lô ngắn (`< 4,000 ký tự`)** | 1 lô | **100.0%** (1/1) | **0.0%** | 0.0% (0/1) | **100.0%** (1/1) |
| **2. Lô trung bình (`4,000 – 10,000 ký tự`)** | 1,163 lô | **56.9%** (662 lô) | **30.4%** (354 lô) | **5.0%** (58 lô) | **95.0%** (1,105 lô) ⚠️ |
| **3. Lô dài (`10,000 – 15,000 ký tự`)** | 242 lô | **84.3%** (204 lô) | **5.8%** (14 lô) | **33.5%** (81 lô) | **62.4%** (151 lô) ⚠️ |

* **Giải thích từ số đo:** Khi một lô chứa nhiều sự kiện hỗn hợp có độ dài từ `4,000 – 15,000 ký tự` (~1,500 – 4,500 tokens), **LLaMA 3.2 (3B) bị suy giảm khả năng chú ý (Attention Dilution)** trên văn bản JSON dài, dẫn tới việc không dám đưa ra quyết định và đẩy **95.0% số lô trung bình** và **62.4% số lô dài** về nhãn `UNKNOWN`. Ngược lại, **Qwen 2.5 (3B)** duy trì khả năng đọc ngữ cảnh dài cực tốt, khẳng định chính xác **84.3% ở nhóm lô dài** (chỉ có 5.8% `UNKNOWN`).

### 4.2. Phân tích theo Kiểu Sự kiện (Event Type) trên 1,406 lô máy thật

| Nhóm Kiểu Sự Kiện trong Lô | Số lượng lô | Qwen 2.5 (`NORMAL` / `ALERT` / `UNKNOWN`) | LLaMA 3.2 (`NORMAL` / `ALERT` / `UNKNOWN`) | Nguyên nhân kỹ thuật từ số đo |
| :--- | :---: | :---: | :---: | :--- |
| **A. Lô chứa PowerShell ScriptBlock (`4104 / 4103 / 400`)** | 323 lô | **`NORMAL`: 90.4% (292 lô)**<br>`ALERT`: 3.4% (11 lô)<br>`UNKNOWN`: **4.3% (14 lô)** | `NORMAL`: 30.0% (97 lô)<br>`ALERT`: 0.0% (0 lô)<br>**`UNKNOWN`: 69.7% (225 lô)** ⚠️ | Qwen 2.5 được pre-train rất mạnh trên dữ liệu Code/Script nên đọc hiểu mã nguồn PowerShell 4104 cực tốt (90.4% khẳng định đúng NORMAL). LLaMA 3.2 gặp đoạn mã PowerShell phức tạp là trả về `UNKNOWN` tới 69.7% (và ngay trên bài test Local Ca 3, LLaMA cũng trả về `UNKNOWN` trước lệnh `Invoke-Mimikatz`!). |
| **B. Lô chứa Đăng nhập & Xác thực (`4624 / 4625 / 4648`)** | 289 lô | **`NORMAL`: 75.8% (219 lô)**<br>`ALERT`: 2.4% (7 lô)<br>`UNKNOWN`: **13.8% (40 lô)** | `NORMAL`: 9.7% (28 lô)<br>`ALERT`: 0.0% (0 lô)<br>**`UNKNOWN`: 90.3% (261 lô)** ⚠️ | Qwen 2.5 đối chiếu tốt bảng thống kê số lượng `4624/4625` ở đầu prompt (75.8% NORMAL). LLaMA 3.2 khi không thấy trường `CommandLine` trong sự kiện 4624 đã trả về `UNKNOWN` tới 90.3%. |
| **C. Lô chứa Sự kiện Audit Hệ thống mở rộng (`4907 / 5379 / 4672...`)** | 790 lô | **`NORMAL`: 44.8% (354 lô)**<br>`ALERT`: 8.5% (67 lô)<br>`UNKNOWN`: **39.7% (314 lô)** | `NORMAL`: 1.6% (13 lô)<br>`ALERT`: 0.0% (0 lô)<br>**`UNKNOWN`: 97.2% (768 lô)** ⚠️ | Các sự kiện 4907 (SACL change) và 5379 (Credential Manager read) có cấu trúc XML lồng nhau sâu. LLaMA 3.2 gần như "bỏ cuộc" hoàn toàn (**97.2% UNKNOWN**), trong khi Qwen 2.5 vẫn phân loại thành công 44.8% NORMAL. |

### 4.3. Phân tích theo Độ nhạy với Prompt Tiếng Việt & Ràng buộc JSON Schema (`Reasoning-First Schema`)
- Hệ thống của nhóm sử dụng **Prompt Hệ thống bằng Tiếng Việt** kết hợp ép kiểu đầu ra **`BatchVerdict` (Reasoning-First JSON Schema)** bắt buộc mô hình phải sinh `detected_stages` $\rightarrow$ `evidence_refs` $\rightarrow$ `reason` trước khi gán `label`.
- Khi `label = "NORMAL"`, prompt yêu cầu `detected_stages = []` và `evidence_refs = []`. **Qwen 2.5 (3B)** có năng lực Instruction-Following (tuân thủ chỉ dẫn đa điều kiện bằng tiếng Việt) rất cao nên khớp hoàn toàn với quy tắc này.
- Ngược lại, **LLaMA 3.2 (3B)** khi gặp quy tắc *"Nếu dữ liệu không đủ căn cứ thì đặt UNKNOWN"* đã kích hoạt cơ chế phòng vệ quá mức (Over-cautious Abstention), dẫn tới trên bộ Benchmark 600 ca LLaMA bị `UNKNOWN` tới **146/600 ca (24.3%)**, làm tụt Recall ở Bài 2 (Chuỗi tấn công đa bước) xuống chỉ còn **32.0%** so với **56.0%** của Qwen 2.5.
