# BÁO CÁO BÀI THỰC HÀNH TUẦN 8
**Môn học:** Đồ Án Chuyên Ngành An Toàn Thông Tin

| Họ và tên: | Nhan Huỳnh Lâm<br>Trần Minh Thắng | MSSV: | 2387700037<br>2387700063 |
| :--- | :--- | :--- | :--- |
| **Lớp:** | 23DATA1 | **Ngày thực hiện:** | 05/12/2026 |

**Video demo:** https://youtu.be/jP3FUk31drA

---

# HỆ THỐNG GIÁM SÁT AN NINH WINDOWS EVENT LOG BẰNG AI LOCAL (WINLOG SOC)
### Chạy lại bộ 600 ca, đo nhiệt độ GPU, sửa dữ liệu sinh ca, bổ sung luật LOLBin, sửa ReAct vòng lặp thật và đo trên máy local

---

## Tóm tắt

Tuần này Lâm chạy lại toàn bộ bộ 600 ca trên máy local (GPU 4 GB) với ba thay đổi lớn: đo nhiệt độ/tải GPU và CPU khi chạy, tự dừng khi GPU đạt 80°C và lưu kết quả sau từng ca, sinh lại 70 ca dữ liệu bị lặp, thêm luật và prompt cho nhóm LOLBin. Số liệu trong các báo cáo cũ đã được cập nhật theo lần chạy mới.

Cùng tuần (commit `5ff2640`, ngày 03/12/2026), Thắng sửa ReAct thành vòng lặp thật (mỗi lượt chọn một công cụ hoặc kết luận, tối đa 3 lần gọi công cụ), mở rộng chạy cho cả lô UNKNOWN, sửa cách gọi công cụ và bổ sung kiểm thử (chạy lại bộ test ở commit này ngày 06/12: 121 test đạt, 5 test bỏ qua). Thắng đo lại trên laptop RTX 4050 6 GB bằng code đã sửa (5 ca tự soạn: cả hai mô hình đúng 4/5 ca, chạy 100% trên GPU, tổng trung bình 7,16 s với Qwen và 12,37 s với LLaMA), tổng hợp bảng so sánh với DeepBlueCLI thật và Hayabusa + luật Sigma thật trên 66 ca có nhãn (DeepBlueCLI thật bắt 10/13 nhưng báo nhầm 18/51, F1 0,533; Qwen bản khoá 25/11 bắt 9/13, báo nhầm 10/51, F1 0,611; luật của nhóm đạt F1 0,800) và đính chính số liệu tuần 7.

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
- Số liệu quét log thật trên 3 máy (4 bộ, 149.363 sự kiện; xem mục 8) chưa chạy lại với code mới.
- DeepBlueCLI và Sigma trong bộ 600 ca là luật regex mô phỏng, không phải công cụ gốc.

---

## 1. Các thay đổi từ 30/11 đến 05/12/2026

| STT | Ngày | Việc đã làm | Minh chứng |
| :---: | :---: | :--- | :---: |
| 1 | 01/12 | Thu và đưa vào repo bộ log Windows thật (`An_Windows_Log_20261127_201830`, khoảng 35 nghìn dòng PowerShell, Security) cùng báo cáo ReAct 35K; chạy hybrid cho Qwen và Llama | Commit `5eee925` |
| 2 | 03/12 | Sửa ReAct thành vòng lặp thật, chạy thêm với lô UNKNOWN, sửa cách gọi công cụ, thêm kiểm thử; đo máy local RTX 4050; tổng hợp so sánh với DeepBlueCLI thật và đính chính số liệu tuần 7 | Commit `5ff2640`, Mục 2 |
| 3 | 05/12 | Đo GPU/CPU khi chạy (nhiệt độ GPU, % GPU, % CPU, VRAM) | Hình 2 |
| 4 | 05/12 | Tự dừng khi GPU ≥ 80°C, đợi nguội còn ≤ 70°C rồi chạy tiếp; lưu CSV sau từng ca; thử lại khi ghi file bị khoá | Hình 1 |
| 5 | 05/12 | Sinh lại 70 ca (Bài 2 và 3, ca 16–50) cho đa dạng; sửa lỗi XML khi lệnh có ký tự `&`, `<`, `>` | Mục 4 |
| 6 | 05/12 | Thêm luật và prompt LOLBin (msiexec, odbcconf, InstallUtil, MSBuild, pcalua, wmic) | Hình 3 |
| 7 | 05/12 | Thử thêm nhóm "tắt phòng thủ" rồi **hoàn tác** theo yêu cầu, giữ kết quả cũ | Mục 5 |
| 8 | 05/12 | Chạy bộ 600 ca và so sánh với các lần chạy trước | Hình 4, 5 |
| 9 | 05/12 | Cập nhật `BAO_CAO_KET_QUA_600_CA_NHL.md`, `COMPARISON_REPORT.md` (thêm ghi chú) và báo cáo ReAct/local (đổi tên thành Tuần 8) | Các file trong `results/` |
| 10 | 05/12 | Mở rộng bộ demo lên 19 kịch bản, in chuỗi ReAct trên server, thêm so sánh nhanh các công cụ | Mục 7 |
| 11 | 05/12 | Tóm tắt kết quả quét 4 bộ log trên 3 máy thật (Kaggle, Colab) | Mục 8 |

> **Về hình minh chứng:** Hình 1, 3, 4, 5 là ảnh chụp màn hình thật VS Code ngày 05/12/2026. Hình 2 là bảng dựng lại từ `local_benchmark_metrics.csv` vì ảnh chụp thật bị cắt mất các cột nhiệt độ.

---

## 2. ReAct vòng lặp thật và đo trên máy local RTX 4050 (Thắng)

### 2.1. Thay đổi ReAct so với tuần 7

| Điểm | Tuần 7 (29/11) | Tuần 8 (03/12) |
| :--- | :--- | :--- |
| Khi nào chạy | Chỉ khi vòng 1 ra ALERT nên chỉ gỡ được báo nhầm, không cứu được ca bỏ sót (LLaMA Ca 3 ra UNKNOWN không được xem lại) | Vòng 1 ra ALERT hoặc UNKNOWN (vòng 1 ra NORMAL thì vẫn không chạy, nên Qwen Ca 5 vẫn chưa được xem lại) |
| Đổi nhãn | ReAct gỡ → NORMAL; ReAct nói tấn công nhưng chỉ ra sự kiện ngoài lô cũng bị tính là gỡ | ReAct xác nhận → chạy lại ground_verdict trên kết luận của ReAct, qua mới thành ALERT. ReAct gỡ lô ALERT → NORMAL nếu không có luật mạnh. ReAct gỡ lô UNKNOWN → NORMAL chỉ khi luật không thấy tín hiệu nào; còn tín hiệu yếu thì giữ UNKNOWN để vào REVIEW cho người xem. ReAct không chỉ ra được sự kiện của lô, hoặc lỗi → giữ nguyên nhãn vòng 1 |
| Cách chạy | Mô hình chọn 1–3 công cụ một lần, code chạy hết, mô hình kết luận một lần; code luôn tự thêm tra MITRE | Vòng lặp thật: mỗi lượt mô hình chọn MỘT công cụ hoặc final; kết quả công cụ được đưa lại cho lượt sau; tối đa REACT_MAX_STEPS (mặc định 3) lần gọi, lượt cuối chỉ được kết luận |
| Lỗi | `except Exception: pass` → quay về cách cũ mà không báo; lượt chọn công cụ lỗi thì code tự đoán công cụ | Lỗi được ghi vào react_error; kết quả ghi rõ vòng 2 chạy bằng react hay self_check |
| Tool MITRE | 7 kỹ thuật, tiêu chí trình bày như tri thức MITRE | 11 kỹ thuật (thêm T1069 trinh sát nhóm, T1569.002 di chuyển ngang, T1053.005 scheduled task, T1070.001 xoá log); ghi rõ tiêu chí là nhóm soạn theo tài liệu MITRE / Microsoft |
| Kiểm thử | 4 test công cụ viết kiểu pytest nên lệnh unittest discover của dự án không chạy | 4 test đó chuyển sang unittest và được chạy; thêm 21 test cho vòng lặp ReAct, quy tắc đổi nhãn vòng 2, ground_verdict (tests/test_react_agent.py), 6 test cho bộ đo local (tests/test_local_benchmark.py) và 2 test cho bộ canh nhiệt / nhật ký GPU; không gọi Ollama |

Đã đo thời gian / tài nguyên trên máy local (mục 2.2). Chưa chạy ReAct mới trên 66 ca có nhãn của eval_real/, nên chưa có Precision / Recall / F1 của ReAct.

### 2.2. Đo trên laptop RTX 4050

- Máy: AMD Ryzen 7 7840HS, NVIDIA RTX 4050 Laptop 6 GB, Ollama local, 2 mô hình `qwen2.5:3b-instruct-q4_K_M` và `llama3.2:3b-instruct-q4_K_M` (cùng mã với lượt Colab).
- Cách đo (`core/local_benchmark.py`): mỗi ca chạy đúng đường của hệ thống (vòng 1 → vòng 2 ReAct khi vòng 1 ra ALERT / UNKNOWN → gộp với luật). Trước mỗi ca gỡ mô hình khỏi VRAM (mọi ca nạp nguội); trước mỗi lần gọi mô hình chờ GPU ≤ 55 °C, ≥ 78 °C thì dừng. Thời gian chờ nguội được trừ khỏi thời gian của mô hình. GPU đo liên tục trong lúc chạy (nvidia-smi mỗi 0,5 s), `ollama ps` cho biết tỉ lệ CPU / GPU.
- Nguồn số: `results/local_benchmark_metrics.csv`. Chạy 2 lần (trước và sau khi sửa cách gọi công cụ của ReAct): nhãn vòng 1 và nhãn cuối giống hệt nhau ở cả 10 lượt; bảng dưới là lần thứ 2.

| Ca | Nhãn thật | Qwen: vòng 1 → cuối | Qwen: thời gian | LLaMA: vòng 1 → cuối | LLaMA: thời gian |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Ca 1: Tác vụ Văn phòng & Quản trị Lành tính (Normal Baseline) | NORMAL | NORMAL → NORMAL (đúng) | 4,27 s | NORMAL → NORMAL (đúng) | 3,94 s |
| Ca 2: Ca Biên Khó (VS Code chạy PowerShell -EncodedCommand hợp lệ & certutil -hashfile) | NORMAL | NORMAL → ALERT (SAI) | 4,93 s | UNKNOWN → ALERT (SAI) | 4,41 s + ReAct 8,30 s |
| Ca 3: Tấn công PowerShell C2 Download Cradle & Mimikatz Credential Dump (T1059.001 / T1003) | ALERT | ALERT → ALERT (đúng) | 4,05 s + ReAct 14,07 s | UNKNOWN → ALERT (đúng) | 3,97 s + ReAct 9,13 s |
| Ca 4: Chuỗi tấn công Dò mật khẩu Brute-Force + Tạo Backdoor Admin (T1110 -> T1136 -> T1098) | ALERT | NORMAL → ALERT (đúng) | 4,57 s | ALERT → ALERT (đúng) | 4,72 s + ReAct 10,79 s |
| Ca 5: Tắt Windows Defender + Xóa Shadow Copy + LOLBAS Certutil Download (T1562 / T1490 / T1218) | ALERT | NORMAL → ALERT (đúng) | 3,91 s | ALERT → ALERT (đúng) | 4,55 s + ReAct 12,05 s |

| Chỉ số (5 ca) | Qwen 2.5 3B | LLaMA 3.2 3B |
| :--- | :---: | :---: |
| Kết quả cuối đúng | 4/5 | 4/5 |
| Vòng 1 (AI) đúng | 3/5 | 3/5 |
| Vòng 1, trung bình (gồm nạp mô hình) | 4,35 s (nạp TB 2,54 s) | 4,32 s (nạp TB 2,52 s) |
| ReAct, trung bình | 14,07 s (1 ca) | 10,07 s (4 ca) |
| Tổng, trung bình | 7,16 s | 12,37 s |
| Chờ nguội ở ca có ReAct (không tính vào thời gian) | khoảng 12,69 s / ca | khoảng 12,75 s / ca |
| VRAM cao nhất (cả card, nền 0 MiB) | 2,405 MiB | 3,073 MiB |
| Nhiệt độ GPU cao nhất | 71,47 °C | 69,77 °C |
| Chạy trên | 100% GPU | 100% GPU |

**Đọc kết quả:**

- Luật của nhóm quyết định kết luận cuối ở cả 5 ca: chỉ chạy luật cũng ra đúng 4 ca tấn công; AI và ReAct không làm đổi kết luận cuối nào (ví dụ Qwen vòng 1 ra NORMAL ở Ca 4, Ca 5 nhưng luật mạnh vẫn bắt).
- Ca 2 (ca biên khó) bị báo nhầm ở cả hai mô hình do luật mạnh "PowerShell mã hoá" luôn thắng nên ReAct không gỡ được. Bảng tuần 7 ghi Qwen Ca 2 là NORMAL vì code đo cũ không gộp kết quả với luật như hệ thống thật.
- ReAct gọi công cụ thật: ví dụ ở Ca 3, Qwen gọi `get_process_tree('powershell.exe')`, `get_process_tree('rundll32.exe')`, `get_logon_history('user NHAN-LAM')`; LLaMA gọi `lookup_mitre_technique('T1059.001')`, `get_process_tree('powershell.exe')`, `get_logon_history('4625 4624 4648 NHAN-LAM')`. Lỗi ở lần đo đầu (Qwen gọi 3 lần y hệt và ghi cả cú pháp hàm vào tham số) đã được sửa.
- Trên card 6 GB cả hai mô hình chạy 100% trên GPU. 5 ca là kịch bản tự soạn để đo thời gian / tài nguyên và minh hoạ ReAct, không phải bộ đánh giá độ chính xác.

### 2.3. So sánh với DeepBlueCLI thật trên 66 ca có nhãn

Nguồn: `eval_real/SO_SANH_TOAN_BO_LOG_full_test.md` (bảng chính). 66 ca có nhãn gồm 13 ca tấn công scored, 2 ca coverage, 51 cửa sổ log bình thường của máy thật (22–24/11). DeepBlueCLI và Hayabusa là công cụ thật, đọc toàn bộ evtx; Qwen / LLaMA chạy bản trước khi có ReAct (đã khoá ngày 25/11). Báo cáo tuần 7 dùng cột "DeepBlueCLI" là bản mô phỏng bằng regex; bảng này dùng công cụ thật.

| Công cụ | Bắt tấn công scored | Bắt coverage | Báo nhầm / 51 cửa sổ | Precision | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Qwen 2.5 3B (luật + AI) | 9/13 (69,2%) | 2/2 | 10/51 (19,6%) | 52,4% | 0,611 |
| LLaMA 3.2 3B (luật + AI) | 9/13 (69,2%) | 2/2 | 17/51 (33,3%) | 39,3% | 0,512 |
| Luật của nhóm (không AI) | 8/13 (61,5%) | 2/2 | 0/51 (0%) | 100% | 0,800 |
| DeepBlueCLI (thật) | 10/13 (76,9%) | 2/2 | 18/51 (35,3%) | 40,0% | 0,533 |
| Hayabusa + luật Sigma thật | 10/13 (76,9%) | 2/2 | 15/51 (29,4%) | 44,4% | 0,571 |
| Sigma mô phỏng (regex) | 7/13 (53,8%) | 1/2 | 6/51 (11,8%) | 57,1% | 0,552 |

Lưu ý khi dùng bảng: chỉ có 13 ca tấn công nên khoảng tin cậy rộng (bắt tấn công 42–87% với Qwen); 8/13 ca là file mẫu đi kèm DeepBlueCLI nên phép so có lợi cho DeepBlueCLI; ở bộ này luật của nhóm có F1 cao nhất.

### 2.4. Vì sao chọn Qwen

- Mục 4.1–4.3 của báo cáo tuần 7 chỉ dùng log bình thường (không có ca tấn công), nên chỉ đo được độ "dứt khoát" (NORMAL so với UNKNOWN), không đo được bắt tấn công. Trên log toàn bình thường, 87 ALERT của Qwen đều là báo nhầm; còn LLaMA ít ALERT vì để 89% lô ở UNKNOWN (không kết luận), không phải vì phân loại đúng.
- Trên bộ ca có nhãn (mục 2.3), cùng luật + AI, cùng máy (Colab T4): Qwen báo nhầm 10/51 so với LLaMA 17/51, UNKNOWN trên ca bình thường 1 so với 10, bắt tấn công ngang nhau 9/13. LLaMA để trống giai đoạn tấn công ở 18/29 lần ALERT (Qwen 4/22; nguồn `eval_real/combined_results_full_test.csv`, tính cả 1 ca chưa gán nhãn), và mất 2 ca OpenSSH khi lô ngập sự kiện 4103 (ALERT → UNKNOWN). Đây là lý do chọn Qwen dựa trên số đo có nhãn của nhóm.
- Về tốc độ: trên Kaggle T4 LLaMA nhanh hơn (4,62 s/lô so với 8,14 s), nhưng trên Colab T4 với bộ ca có nhãn Qwen nhanh hơn (trung vị 8,95 s/ca so với 11,97 s/ca). Trên laptop RTX 3050 4 GB, LLaMA chỉ dùng GPU 26–39% trong khi Qwen 92–96% (số đọc một lần sau mỗi lượt gọi bằng code cũ, chỉ là dấu hiệu, chưa phải bằng chứng): có thể một phần LLaMA chạy trên CPU vì thiếu VRAM. Trên RTX 4050 6 GB (mục 2.2) cả hai mô hình chạy 100% trên GPU, LLaMA dùng 3,073 MiB VRAM so với 2,405 MiB của Qwen, và vòng 1 của hai mô hình nhanh ngang nhau. Code đo mới ghi cột ollama_processor (`ollama ps`) để kiểm điều này; tốc độ vì vậy phụ thuộc phần cứng, không chỉ do mô hình.

### 2.5. Đính chính số liệu tuần 7

Đã ghi tại chỗ trong báo cáo tuần 7 (`results/BAO_CAO_REACT_VA_BENCHMARK_LOCAL_TUAN_7.md`). Tóm tắt:

- Ca 5 của Qwen ghi "ĐÚNG, 10,30 s" nhưng file đo ghi NORMAL (sai, bỏ sót), 1,88 s. Qwen đúng 4/5 chứ không phải 5/5.
- Cột VRAM 2,307 MiB là số gán cứng trong code đo cũ, không phải số đo.
- Cột "DeepBlueCLI" là bản mô phỏng bằng regex, không phải công cụ thật.
- "Minh chứng 1" (ReAct chặn báo nhầm ở Ca 2) không khớp với lần chạy được ghi trong file đo.

### 2.6. Kiểm thử

Chạy bộ kiểm thử tự động ở đúng commit `5ff2640` (ngày 06/12/2026): đạt 121 test trong 0,754 giây (OK), 5 test bỏ qua (skipped=5) vì bản chạy tạm không kèm `data_benchmark/` và ca `lam_full_*`. Tình trạng kiểm thử ở bản mới nhất `d5ada5a` được ghi ở mục 9.

---

## 3. Đo nhiệt độ, tải máy và tạm dừng khi nóng

- Lớp `PeakSampler` trong `core/local_benchmark.py` lấy mẫu nền khi mô hình chạy, ghi giá trị cao nhất của nhiệt độ GPU, % GPU, % CPU và VRAM vào `results/local_benchmark_metrics.csv`. Đã bỏ giá trị VRAM gán cứng 2307 MiB.
- Không đo được nhiệt độ CPU (cần driver ngoài như LibreHardwareMonitor không chạy ổn trên máy này), nên chỉ đo nhiệt độ GPU; % CPU vẫn đo được. LibreHardwareMonitor đã được gỡ khỏi máy.
- Hàm `pace_model_calls` bọc các lệnh gọi mô hình: GPU ≥ 80°C thì tạm dừng, đợi ≤ 70°C mới chạy tiếp, ≥ 90°C thì dừng hẳn.
- Kết quả 5 ca × 2 mô hình: Qwen đỉnh 61–72°C, Llama 66–71°C, VRAM khoảng 2,3/4 GB; chưa chạm ngưỡng 80°C.

![Hình 1](images/anh2_tam_dung_gpu.png)
*Hình 1: Hàm tạm dừng khi GPU quá nóng.*

![Hình 2](images/hinh3.png)
*Hình 2 (dựng lại từ CSV): Kết quả đo nhiệt độ GPU, % GPU, % CPU, VRAM của 5 ca local.*

---

## 4. Sinh lại 70 ca dữ liệu

Kết quả Qwen Bài 2 tụt xuống còn 44% ở lần chạy đầu của tuần. Nguyên nhân gồm hai phần: nhiều ca tấn công trong Bài 2 và 3 chỉ là một sự kiện lặp lại (không đủ ngữ cảnh), và prompt mới không còn coi `-ep bypass` đơn lẻ là tấn công. Lâm sinh lại 35 ca Bài 2 và 35 ca Bài 3 thành chuỗi lệnh khác nhau, đồng thời sửa lỗi sinh file XML sai khi lệnh có ký tự đặc biệt (ca `b1_att_47` chứa `2>&1`).

## 5. Luật và prompt LOLBin

Thêm các mẫu hẹp vào `correlate_security_events` (ví dụ `msiexec /i` tới URL ngoài, `MSBuild` chạy tệp trong Public/Temp) và một dòng tương ứng vào prompt, kèm dòng "bình thường" để tránh báo nhầm khi cài MSI cục bộ.

![Hình 3](images/anh1_luat_lolbin.png)
*Hình 3: Thay đổi trong `core/analyze.py` (git diff).*

Nhóm luật "tắt phòng thủ" (Add-MpPreference, v.v.) đã thử nhưng không giữ lại; kết quả và mã được hoàn về bản trước đó.

---

## 6. Kết quả chạy 600 ca qua các lần

![Hình 4](images/anh4_ket_qua_600.png)
*Hình 4: Bảng tổng thể 600 ca (`comparison_summary.csv`).*

![Hình 5](images/anh5_bao_cao.png)
*Hình 5: Báo cáo kết quả 600 ca đã cập nhật số liệu mới.*

Qwen còn bỏ sót 15 ca: `b1_29`, `b1_41`, `b2_32`, `b2_45`, `b2_47`, `b3_17`, `b3_18`, `b3_21`, `b3_22`, `b3_25`, `b3_45`, `b3_47`, `b3_48`, `b3_49`, `b3_50` (đa số là Bài 3, nhóm né tránh phòng thủ). Llama báo động giả 38 ca ở Bài 2 và 3 ca ở Bài 3.

Thời gian chạy trọn bộ 600 ca khoảng 3,5–4 giờ cho hai mô hình.

---

## 7. Các kịch bản triển khai (demo client–server)

Theo góp ý của thầy, bộ demo mở rộng từ 11 lên **19 kịch bản (Demo 0–18)** và thêm 3 mục tiện ích. Mỗi kịch bản là một file `.bat` trong `demos/` (cũng có trong `client_package/demos/` để chép sang máy ảo), chạy qua `bat/run_demo.bat` hoặc `simulate_attack.ps1 -Demo N`.

| Nhóm | Demo | Nội dung | Kỳ vọng |
| :--- | :---: | :--- | :---: |
| Nền tảng (đã có) | 0–6 | Lành tính, brute-force, PowerShell tải mã C2, trích xuất mật khẩu LSASS, tạo tài khoản backdoor, Registry Run, chuỗi kết hợp | 0: NORMAL, còn lại ALERT |
| Mở rộng tấn công | 7–9 | LOLBAS (`certutil`, `bitsadmin`), tắt Defender và xoá shadow copy, `schtasks` và WMI | ALERT |
| Ca biên khó | 10 | `certutil -hashfile` và VS Code chạy `-EncodedCommand` hợp lệ | NORMAL (cả hai mô hình hiện báo nhầm) |
| Lành tính mới | 11–14 | Cài MSI nội bộ, build MSBuild, tạo tài khoản nhân viên, thư mục chia sẻ và `robocopy` | NORMAL |
| Tấn công mới | 15–18 | Kerberoasting, xoá log bằng `wevtutil`, `reg save` SAM/SYSTEM, `msiexec`/`msbuild` tải payload | ALERT |
| Tiện ích menu | 19–21 | Đo local (nhiệt độ, VRAM, % GPU/CPU); mở thư mục demo; **so sánh nhanh** Qwen/Llama/DeepBlueCLI/Sigma/Rule-only trên 12 ca | - |

Các điểm đã bổ sung:

- **Hiển thị ReAct:** server in từng bước Thought, Action, Observation và kết luận cuối (XÁC NHẬN, BÁC BỎ, KHÔNG KẾT LUẬN) ngay trên cửa sổ server; không có lô nghi vấn thì in `[ReAct] Không kích hoạt`.
- **Số đo thay cho nhận định:** `core/compare_demo.py` cho Precision, Recall, F1, báo nhầm, thời gian và GPU đỉnh; `core/phan_tich_qwen_llama.py` phân tích vì sao Qwen hơn Llama từ dữ liệu 600 ca (mục 5A báo cáo 600 ca).
- **Chống trùng cảnh báo:** `ALERT_DEDUP_MINUTES` đặt 1 phút khi demo, để chạy lại kịch bản vẫn có tin Telegram.
- **Lỗi script tự gây cảnh báo:** ghi ScriptBlock (Event 4104) lưu cả mã nguồn của `simulate_attack.ps1`, nên các chữ như Mimikatz hay `comsvcs.dll` trong file bị luật T1003 coi là bằng chứng. Đã tách các chuỗi khoá bằng phép nối chuỗi và kiểm tra từng hàm không còn kích hoạt luật cứng.
- **Defender chặn script:** thêm `client_package/allow_demo_in_defender.bat` (loại trừ thư mục, chỉ dùng trên máy ảo lab).

**Minh chứng chạy thật (ngày 05/12/2026, máy ảo Windows 10 làm client, máy host làm server):**

![Hình 6](images/anh13_may_ao_menu_demo.png)
*Hình 6: Menu demo trên máy ảo `Log_Win10_DACN`. Máy ảo vẫn dùng bản `client_package` cũ (menu còn ghi Mimikatz, mục 19–20 khác bản mới), cần chép lại bản đã sửa.*

![Hình 7](images/anh9_client_agent.png)
*Hình 7: Client Agent trên máy `DESKTOP-D3804BR` phát hiện 12 sự kiện mới (11 sự kiện 4688, 1 ScriptBlock 4104) và truyền sang server. Dòng lỗi ở đầu là lần kiểm tra kết nối đầu tiên bị quá thời gian vì server chưa chạy; agent tự tiếp tục và kết nối lại.*

![Hình 8](images/anh12_dashboard_canh_bao.png)
*Hình 8: Dashboard WinLog SOC (`https://192.168.153.1:8443/dashboard`) hiển thị 26 cảnh báo. Cột nguồn quyết định ghi `RULE` (chỉ luật cứng) hoặc `RULE+AI`; có các kỹ thuật T1562.001/T1490, T1136/T1098, T1059.001, T1558.003.*

![Hình 9](images/anh11_telegram_tat_defender.png)
*Hình 9: Tin Telegram do n8n gửi cho kịch bản tắt Defender và xoá shadow copy (T1562.001, T1490).*

![Hình 10](images/anh10_telegram_reg_save.png)
*Hình 10: Tin Telegram lúc 22:12 có nhắc lệnh `reg save` vào SAM/SYSTEM trong nhận định của AI; kỹ thuật ghi nhận là T1059.001 và Persistence, chưa phải T1003.*

Giới hạn: Demo 15–18 chỉ ghi lệnh ra bằng `Write-Output`, không chạy lệnh thật, nên chưa kiểm chứng luật cứng có bắt được hay không; Demo 10 vẫn bị cả hai mô hình báo nhầm; cần chạy lại trên máy ảo sau khi tách chuỗi để xác nhận Demo 0 không còn báo giả.

---

## 8. Tóm tắt kết quả quét log trên 3 máy thật

Ngoài bộ 600 ca tự sinh, nhóm có **4 bộ log Windows thật từ 3 máy** (tổng 149.363 sự kiện, 5.742 lô), quét bằng Qwen 2.5 3B và Llama 3.2 3B trên Kaggle và Google Colab (GPU Tesla T4). Bảng đầy đủ và các chỉ số nằm ở `results/log_mat_that.md`.

| Máy / bộ log | Thời gian log | Sự kiện | Lô | Nền tảng | Kịch bản |
| :--- | :--- | :---: | :---: | :--- | :--- |
| NHAN-LAM-LAPTOP | đến 24/11/2026 | 32.959 | 1.406 (KB3: 1.309) | Kaggle, 1 × T4 | Kịch bản 2 (Hybrid) và Kịch bản 3 (thuần AI) |
| DENIA (`..._212041`) | 23–27/11/2026 | 36.086 | 1.309 | Kaggle, 2 × T4 | Kịch bản 2 |
| DENIA (`..._105824`) | 19–28/11/2026 | 44.560 | 1.867 | Kaggle, 2 × T4 | Kịch bản 2 |
| An (`DESKTOP-211A9TS`) | đến 27/11/2026 | 35.758 | 1.160 | Colab Pro, 1 × T4 | Kịch bản 2 + ReAct, so với DeepBlueCLI và Rule-Only |

**Kết quả chính (Qwen 2.5 3B, cảnh báo cuối cùng trên số lô):**

| Máy | Qwen: ALERT cuối | Llama: ALERT cuối | Luật cứng bắt | Ghi chú |
| :--- | :---: | :---: | :---: | :--- |
| NHAN-LAM (máy văn phòng) | 87/1.406 = 6,19% (KB2); 98/1.309 = 7,49% (KB3) | 0 (KB2); 1 (KB3) | 0 lô | Mọi ALERT coi là báo động giả |
| DENIA (máy từng chạy bài thực hành) | 257 = 19,63% và 334 = 17,89% | 3 = 0,23% và 11 = 0,59% | 5 lô (bộ 105824) | Có hành vi thật, tỉ lệ này không phải FPR |
| An (máy trạm thường) | 3/1.160 = 0,26% | 0 | 0 lô | ReAct hạ 18/21 lô nghi vấn của Qwen; DeepBlueCLI báo 28 lô (2,41%) |

- Luật cứng chỉ kích hoạt ở DENIA, 5 lô đúng hành vi tắt Defender (`Set-MpPreference`) và Scheduled Task `LeakTest` chạy PowerShell `-ExecutionPolicy Bypass`; hai máy còn lại không có lô nào.
- Llama trả UNKNOWN cho 75–90% số lô, nên ALERT thấp là do không kết luận chứ không hẳn chính xác hơn Qwen.
- Thời gian: Qwen 8–12 giây/lô, Llama 4,6–5,7 giây/lô.
- **Lô lỗi suy luận (ERROR)** (JSON bị cắt giữa chừng hoặc quá thời gian chờ Ollama; không tính là ALERT hay NORMAL, đếm từ file CSV gốc):

| Bộ log | Qwen | Llama |
| :--- | :---: | :---: |
| NHAN-LAM KB3 (1.309 lô) | 77 (5,9%) | 11 (0,8%) |
| NHAN-LAM KB2 (1.406 lô) | 84 (6,0%) | 10 (0,7%) |
| DENIA `..._212041` (1.309 lô) | 21 (1,6%) | 1 (0,1%) |
| DENIA `..._105824` (1.867 lô) | 16 (0,9%) | 0 |
| An (1.160 lô) | 47 (4,1%) | 4 (0,3%) |

  Các bảng tỉ lệ NORMAL/UNKNOWN/ALERT ở `log_mat_that.md` không gồm lô ERROR nên cộng lại có thể dưới 100%. Qwen có nhiều lô ERROR hơn Llama ở cả bốn bộ, và máy An (Qwen 47 lô, có ReAct) lỗi nhiều hơn DENIA; vì vậy tỉ lệ ALERT thấp của An có thể bị ảnh hưởng bởi các lô không kết luận được.

**Giới hạn khi dùng các số này:**
- Số liệu lấy từ các báo cáo cũ, chạy bằng code trước 05/12/2026, **chưa chạy lại với luật LOLBin và prompt mới**; không so trực tiếp với bảng 600 ca.
- Các bộ log **chưa có nhãn từng ca**, nên không có Recall, Precision hay F1, chỉ có tỉ lệ ALERT và độ đặc hiệu; đơn vị đánh giá là lô, không phải từng sự kiện.
- Máy An thấp nhất (0,26%) và có ReAct, nhưng đây là so sánh giữa các máy khác nhau; chưa chạy ReAct và không-ReAct trên cùng một bộ log nên chưa kết luận ReAct là nguyên nhân.
- 3 lô Qwen giữ ALERT ở máy An (lô #253, #445, #730) chưa có người xác nhận là tấn công hay bình thường.
- Số NORMAL/UNKNOWN của Qwen ở Kịch bản 3 trên NHAN-LAM (702 / 432) đã đối chiếu với `scan_windows_log_qwen_NHL_26112026.csv` và khớp báo cáo tuần 7; số cũ trong `log_mat_that.md` (358 / 853) sai và đã sửa.

---

## 9. Hạn chế và việc cần làm tiếp

### 9.1. Việc cần làm tiếp

- Chạy một bộ test độc lập (hoặc chia bộ dev/test) để số liệu không bị ảnh hưởng bởi việc chỉnh luật theo kết quả.
- Chạy lại 4 bộ log thật của 3 máy (149.363 sự kiện: NHAN-LAM 32.959, DENIA 36.086 và 44.560, An 35.758) với code mới (luật LOLBin, prompt mới) để đo lại tỉ lệ báo động giả; hiện chỉ có số đo cũ.
- Xử lý 15 ca Qwen còn sót, chủ yếu nhóm né tránh phòng thủ ở Bài 3.
- Tìm cách giảm UNKNOWN của Llama (119 ca) và báo động giả ở Bài 2.
- Đo nhiệt độ CPU nếu có công cụ phù hợp.
- Đo riêng tác dụng của ReAct trên 600 ca: ReAct đã bật khi chạy nhưng kết quả không ghi ca nào gọi ReAct; cần thêm cột ghi lại hoặc chạy so sánh bật/tắt.
- Chạy ReAct mới trên 66 ca có nhãn trên máy local để có Precision / Recall / F1 của ReAct (vài giờ GPU, có canh nhiệt).
- Cho bộ đo lưu cả vết điều tra (react_trace) để có minh chứng ReAct đầy đủ, thay cho "Minh chứng 1" của tuần 7.
- Ca 2 (VS Code chạy PowerShell mã hoá) bị luật mạnh báo nhầm: cân nhắc có nới luật khi tiến trình cha là trình soạn mã hay không (luật hiện có 0 báo nhầm trên 51 cửa sổ log thật).

### 9.2. Tình trạng bộ kiểm thử ở bản mới nhất

Chạy bộ test ở bản mới nhất `d5ada5a` ngày 06/12/2026: 112 test trong 28,739 giây, chưa đạt (FAILED: failures=2, errors=1):

- 2 test FAIL (`test_base_prompts_unchanged` và `test_noise_guidance_switch` trong `tests/test_full_log.py`): mã băm SHA-256 prompt đã khoá (`8fe535636b94…`) không còn khớp với mã băm hiện tại (`05ce0eeec2a9…`) cho nhóm Event ID [4104, 4624, 4625, 4648, 4688] sau khi sửa prompt. Cần cập nhật mã băm prompt đã khoá hoặc ghi rõ lý do đổi prompt.
- 1 test ERROR (`test_local_benchmark` không import được): `core/local_benchmark.py` dòng 229 gọi import psutil nhưng môi trường thiếu gói psutil (`ModuleNotFoundError: No module named 'psutil'`). Cần cài đặt gói psutil.
