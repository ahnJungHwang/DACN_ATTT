# BÁO CÁO TUẦN 8: REACT AGENT ĐÃ SỬA, ĐO LẠI TRÊN MÁY LOCAL VÀ SO SÁNH VỚI DEEPBLUECLI THẬT
*(Tuần 8/10, 03/12/2026 — tiếp nối báo cáo tuần 7 `results/BAO_CAO_REACT_VA_BENCHMARK_LOCAL_TUAN_7.md`, trả lời các nhận xét của giảng viên)*

| Nhận xét của giảng viên | Tuần 8 đã làm | Mục |
| :--- | :--- | :---: |
| Thêm ReAct: tool tra cây tiến trình, lịch sử đăng nhập, MITRE để agent tự điều tra trước khi kết luận | Sửa ReAct thành vòng lặp thật, chạy cả với lô `UNKNOWN`, sửa cách gọi công cụ, thêm kiểm thử | 2 |
| So sánh thêm DeepBlueCLI và cách chỉ dùng luật | Bảng với DeepBlueCLI **thật** (tuần 7 dùng bản mô phỏng) | 3 |
| Chỉ số: precision, recall, F1, báo nhầm, thời gian, tài nguyên GPU | Precision / Recall / F1 / báo nhầm ở mục 3; thời gian, VRAM, nhiệt độ đo trên máy local ở mục 1 | 1, 3 |
| Giải thích vì sao Qwen hơn LLaMA bằng số đo của nhóm | Bằng chứng trên bộ ca có nhãn và các giới hạn | 4 |
| Hệ thống và demo chạy local, báo cáo có thời gian local | Đo trên laptop RTX 4050 bằng code đã sửa | 1 |

---

## 1. Đo trên máy local bằng code đã sửa (laptop của Thắng)

- **Máy:** AMD Ryzen 7 7840HS, **NVIDIA RTX 4050 Laptop 6 GB**, Ollama local, 2 mô hình `qwen2.5:3b-instruct-q4_K_M` và `llama3.2:3b-instruct-q4_K_M` (cùng mã với lượt Colab).
- **Cách đo** (`core/local_benchmark.py`): mỗi ca chạy đúng đường của hệ thống (vòng 1 → vòng 2 ReAct khi vòng 1 ra `ALERT` / `UNKNOWN` → gộp với luật). Trước mỗi ca gỡ mô hình khỏi VRAM (mọi ca nạp nguội); trước **mỗi** lần gọi mô hình chờ GPU ≤ 55 °C, ≥ 78 °C thì dừng. Thời gian chờ nguội được trừ khỏi thời gian của mô hình. GPU đo liên tục trong lúc chạy (`nvidia-smi` mỗi 0,5 s), `ollama ps` cho biết tỉ lệ CPU / GPU.
- **Nguồn số:** `results/local_benchmark_metrics.csv`; các số dưới đây sinh thẳng từ file đó. Chạy 2 lần (trước và sau khi sửa cách gọi công cụ của ReAct): nhãn vòng 1 và nhãn cuối giống hệt nhau ở cả 10 lượt; bảng là lần thứ 2.

| Ca | Nhãn thật | Qwen: vòng 1 → cuối | Qwen: thời gian | LLaMA: vòng 1 → cuối | LLaMA: thời gian |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Ca 1:** Tác vụ Văn phòng & Quản trị Lành tính (Normal Baseline) | `NORMAL` | `NORMAL` → `NORMAL` (đúng) | 4,27 s | `NORMAL` → `NORMAL` (đúng) | 3,94 s |
| **Ca 2:** Ca Biên Khó (VS Code chạy PowerShell -EncodedCommand hợp lệ & certutil -hashfile) | `NORMAL` | `NORMAL` → `ALERT` (**SAI**) | 4,93 s | `UNKNOWN` → `ALERT` (**SAI**) | 4,41 s + ReAct 8,30 s |
| **Ca 3:** Tấn công PowerShell C2 Download Cradle & Mimikatz Credential Dump (T1059.001 / T1003) | `ALERT` | `ALERT` → `ALERT` (đúng) | 4,05 s + ReAct 14,07 s | `UNKNOWN` → `ALERT` (đúng) | 3,97 s + ReAct 9,13 s |
| **Ca 4:** Chuỗi tấn công Dò mật khẩu Brute-Force + Tạo Backdoor Admin (T1110 -> T1136 -> T1098) | `ALERT` | `NORMAL` → `ALERT` (đúng) | 4,57 s | `ALERT` → `ALERT` (đúng) | 4,72 s + ReAct 10,79 s |
| **Ca 5:** Tắt Windows Defender + Xóa Shadow Copy + LOLBAS Certutil Download (T1562 / T1490 / T1218) | `ALERT` | `NORMAL` → `ALERT` (đúng) | 3,91 s | `ALERT` → `ALERT` (đúng) | 4,55 s + ReAct 12,05 s |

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
- **Luật của nhóm quyết định kết luận cuối ở cả 5 ca.** Chỉ chạy luật cũng ra đúng 4 ca tấn công; ở 5 ca này AI và ReAct không làm đổi kết luận cuối nào (vd Qwen vòng 1 ra `NORMAL` ở Ca 4, Ca 5 nhưng luật mạnh vẫn bắt).
- **Ca 2 (ca biên khó) bị báo nhầm ở cả hai mô hình, do luật chứ không do AI:** VS Code chạy PowerShell `-EncodedCommand` khớp luật mạnh "PowerShell mã hoá", mà luật mạnh luôn thắng nên ReAct không gỡ được. Bảng tuần 7 (mục 1.2) ghi Qwen Ca 2 là `NORMAL` vì code đo cũ không gộp kết quả với luật như hệ thống thật.
- **ReAct gọi công cụ thật:** vd Ca 3, Qwen gọi `get_process_tree('powershell.exe')`, `get_process_tree('rundll32.exe')`, `get_logon_history('user NHAN-LAM')`; LLaMA gọi `lookup_mitre_technique('T1059.001')`, `get_process_tree('powershell.exe')`, `get_logon_history('4625 4624 4648 NHAN-LAM')`. Tên công cụ luôn đúng (schema chỉ cho chọn trong danh sách). Lần đo đầu Qwen gọi 3 lần y hệt và ghi cả cú pháp hàm vào tham số; đã sửa (gỡ cú pháp hàm, tìm được theo mã sự kiện, không chạy lại lệnh vừa gọi).
- **Trên card 6 GB cả hai mô hình chạy 100% trên GPU.** Máy 4 GB của Lâm (báo cáo tuần 7, mục 1.1–1.2) chưa đo lại bằng code mới.
- 5 ca là kịch bản tự soạn, không phải bộ đánh giá; chỉ dùng để đo thời gian / tài nguyên và minh hoạ ReAct. Độ chính xác xem mục 3.

---

## 2. ReAct: thay đổi so với tuần 7 ("tự điều tra trước khi kết luận")

| Điểm | Tuần 7 (29/11) | Tuần 8 (03/12) |
| :--- | :--- | :--- |
| Khi nào chạy | Chỉ khi vòng 1 ra `ALERT` → chỉ gỡ được báo nhầm, không cứu được ca bỏ sót (LLaMA Ca 3 ra `UNKNOWN` không được xem lại) | Vòng 1 ra `ALERT` **hoặc `UNKNOWN`** (vòng 1 ra `NORMAL` thì vẫn không chạy, nên Qwen Ca 5 vẫn chưa được xem lại) |
| Đổi nhãn | ReAct gỡ → `NORMAL`; ReAct nói tấn công nhưng chỉ ra sự kiện ngoài lô cũng bị tính là gỡ | ReAct xác nhận → chạy lại `ground_verdict` trên kết luận của ReAct, qua mới thành `ALERT`. ReAct gỡ lô `ALERT` → `NORMAL` nếu không có luật mạnh. ReAct gỡ lô `UNKNOWN` → `NORMAL` **chỉ khi luật không thấy tín hiệu nào**; còn tín hiệu yếu thì giữ `UNKNOWN` để vào `REVIEW` cho người xem. ReAct không chỉ ra được sự kiện của lô, hoặc lỗi → giữ nguyên nhãn vòng 1 |
| Độ trễ | 2 lượt gọi mô hình mỗi lô `ALERT` | Tối đa `REACT_MAX_STEPS + 1` = 4 lượt mỗi lô `ALERT` / `UNKNOWN`, chưa đo; trên laptop có thể chậm khoảng gấp đôi bản cũ (ước tính). Bộ canh nhiệt của `run_combined_eval.py` kiểm trước **từng** lượt; CSV ghi cấu hình ReAct (`react_config`) vì mã băm prompt chỉ băm vòng 1 |
| Cách chạy | Mô hình chọn 1–3 công cụ một lần, code chạy hết, mô hình kết luận một lần; code luôn tự thêm tra MITRE | **Vòng lặp thật:** mỗi lượt mô hình chọn MỘT công cụ hoặc `final`; kết quả công cụ được đưa lại cho lượt sau; tối đa `REACT_MAX_STEPS` (mặc định 3) lần gọi, lượt cuối chỉ được kết luận |
| Lỗi | `except Exception: pass` → quay về cách cũ mà không báo; lượt chọn công cụ lỗi thì code tự đoán công cụ | Lỗi được ghi vào `react_error`; kết quả ghi rõ vòng 2 chạy bằng `react` hay `self_check` |
| Tool MITRE | 7 kỹ thuật, tiêu chí trình bày như tri thức MITRE | 11 kỹ thuật (thêm T1069 trinh sát nhóm, T1569.002 di chuyển ngang, T1053.005 scheduled task, T1070.001 xoá log); ghi rõ tiêu chí là **nhóm soạn** theo tài liệu MITRE / Microsoft |
| Phạm vi "lịch sử" | Tool tra trong toàn bộ sự kiện của cửa sổ đang phân tích | Không đổi. Muốn tra xa hơn 10 phút thì bật `EVENT_WINDOW_SECONDS` (EventStore gộp sự kiện gần đây của cùng máy) |
| Kết luận trinh sát | `ground_verdict()` xoá mọi kết luận trinh sát nếu không có lệnh trong `CommandLine` / `ScriptBlockText` → 4799 do `net1.exe` bị ép về `NORMAL` trước khi tới ReAct | Tính cả 4798/4799 do net / whoami / powershell / cmd / wmic gọi, 400 `HostApplication`, 4103 `Payload`; chữ "password" của 4797 / 4738 không còn bị xoá nhầm |
| Kiểm thử | 4 test công cụ viết kiểu pytest nên lệnh `unittest discover` của dự án không chạy | 4 test đó chuyển sang unittest và được chạy; thêm 21 test cho vòng lặp ReAct, quy tắc đổi nhãn vòng 2, `ground_verdict` (`tests/test_react_agent.py`), 6 test cho bộ đo local (`tests/test_local_benchmark.py`) và 2 test cho bộ canh nhiệt / nhật ký GPU; không gọi Ollama |

Đã đo thời gian / tài nguyên trên máy local (mục 1). Chưa chạy ReAct mới trên 66 ca có nhãn của `eval_real/`, nên chưa có Precision / Recall / F1 của ReAct.

---

## 3. So sánh với DeepBlueCLI **thật** trên bộ ca có nhãn

Nguồn: `eval_real/SO_SANH_TOAN_BO_LOG_full_test.md` (bảng chính). 66 ca có nhãn: 13 ca tấn công `scored`, 2 ca `coverage`, 51 cửa sổ log bình thường của máy thật (22–24/11). DeepBlueCLI và Hayabusa là công cụ thật, đọc toàn bộ evtx; Qwen / LLaMA chạy bản trước khi có ReAct (đã khoá ngày 25/11). Báo cáo tuần 7 dùng cột "DeepBlueCLI" là bản mô phỏng bằng regex; bảng này dùng công cụ thật.

| Công cụ | Bắt tấn công `scored` | Bắt `coverage` | Báo nhầm / 51 cửa sổ | Precision | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Qwen 2.5 3B (luật + AI) | 9/13 (69,2%) | 2/2 | 10/51 (19,6%) | 52,4% | 0,611 |
| LLaMA 3.2 3B (luật + AI) | 9/13 (69,2%) | 2/2 | 17/51 (33,3%) | 39,3% | 0,512 |
| Luật của nhóm (không AI) | 8/13 (61,5%) | 2/2 | 0/51 (0%) | 100% | 0,800 |
| **DeepBlueCLI (thật)** | 10/13 (76,9%) | 2/2 | 18/51 (35,3%) | 40,0% | 0,533 |
| Hayabusa + luật Sigma thật | 10/13 (76,9%) | 2/2 | 15/51 (29,4%) | 44,4% | 0,571 |
| Sigma mô phỏng (regex) | 7/13 (53,8%) | 1/2 | 6/51 (11,8%) | 57,1% | 0,552 |

Lưu ý khi dùng bảng: chỉ 13 ca tấn công nên khoảng tin cậy rộng (bắt tấn công 42–87% với Qwen); 8/13 ca là file mẫu đi kèm DeepBlueCLI nên phép so có lợi cho DeepBlueCLI; ở bộ này luật của nhóm có F1 cao nhất.

---

## 4. Vì sao chọn Qwen: bằng chứng trên bộ ca có nhãn và các giới hạn
- Mục 4.1–4.3 của báo cáo tuần 7 chỉ dùng log bình thường (không có ca tấn công), nên chỉ đo được độ "dứt khoát" (`NORMAL` so với `UNKNOWN`), không đo được bắt tấn công. Trên log toàn bình thường, **87 ALERT của Qwen đều là báo nhầm**; còn LLaMA ít ALERT vì để 89% lô ở `UNKNOWN` (không kết luận), không phải vì phân loại đúng.
- Trên bộ ca có nhãn (mục 3), cùng luật + AI, cùng máy (Colab T4): Qwen báo nhầm **10/51** so với LLaMA **17/51**, `UNKNOWN` trên ca bình thường **1** so với **10**, bắt tấn công **ngang nhau 9/13**. LLaMA để trống giai đoạn tấn công ở 18/29 lần `ALERT` (Qwen 4/22; nguồn `eval_real/combined_results_full_test.csv`, tính cả 1 ca chưa gán nhãn), và mất 2 ca OpenSSH khi lô ngập sự kiện 4103 (`ALERT` → `UNKNOWN`). Đây là lý do chọn Qwen dựa trên số đo có nhãn của nhóm.
- Về tốc độ: trên Kaggle T4 LLaMA nhanh hơn (4,62 s/lô so với 8,14 s), nhưng trên Colab T4 với bộ ca có nhãn Qwen nhanh hơn (trung vị 8,95 s/ca so với 11,97 s/ca). Trên laptop RTX 3050 4 GB, LLaMA chỉ dùng GPU 26–39% trong khi Qwen 92–96% (số đọc một lần sau mỗi lượt gọi bằng code cũ, chỉ là dấu hiệu, chưa phải bằng chứng): có thể một phần LLaMA chạy trên CPU vì thiếu VRAM. Trên RTX 4050 6 GB (mục 1) cả hai mô hình chạy 100% trên GPU, LLaMA dùng 3,073 MiB VRAM so với 2,405 MiB của Qwen, và vòng 1 của hai mô hình nhanh ngang nhau. Code đo mới ghi cột `ollama_processor` (`ollama ps`) để kiểm điều này; tốc độ vì vậy phụ thuộc phần cứng, không chỉ do mô hình.

---

## 5. Đính chính số liệu tuần 7

Đã ghi tại chỗ trong báo cáo tuần 7. Tóm tắt:
- Ca 5 của Qwen ghi "ĐÚNG, 10,30 s" nhưng file đo ghi `NORMAL` (sai, bỏ sót), 1,88 s. Qwen đúng 4/5 chứ không phải 5/5.
- Cột VRAM 2,307 MiB là số gán cứng trong code đo cũ, không phải số đo.
- Cột "DeepBlueCLI" là bản mô phỏng bằng regex, không phải công cụ thật.
- "Minh chứng 1" (ReAct chặn báo nhầm ở Ca 2) không khớp với lần chạy được ghi trong file đo.

## 6. Việc còn lại
- Chạy ReAct mới trên 66 ca có nhãn trên máy local để có Precision / Recall / F1 của ReAct (vài giờ GPU, có canh nhiệt).
- Đo lại trên máy 4 GB của Lâm bằng `core/local_benchmark.py` bản mới.
- Cho bộ đo lưu cả vết điều tra (`react_trace`) để có minh chứng ReAct đầy đủ, thay cho "Minh chứng 1" của tuần 7.
- Ca 2 (VS Code chạy PowerShell mã hoá) bị luật mạnh báo nhầm: cân nhắc có nới luật khi tiến trình cha là trình soạn mã hay không (luật hiện có 0 báo nhầm trên 51 cửa sổ log thật).

---

## 7. Cập nhật bổ sung ngày 05/12/2026 (RTX 3050 Local & Benchmark 600 ca — Nhân Lâm)

- **Đo lại trên máy RTX 3050 Laptop 4 GB (`NHAN-LAM-LAPTOP`, 05/12/2026):**
  - Cả Qwen 2.5 3B và LLaMA 3.2 3B đạt **4/5 ca** (cùng sai Ca 2 do luật mạnh `-EncodedCommand`).
  - **Qwen 2.5 3B:** Vòng 1 TB **3.66 s**, ReAct TB **9.31 s** (4 ca), tổng TB **11.11 s**; VRAM **2307–2309 MiB**, GPU đỉnh **61–72 °C**, CPU đỉnh **40.1–52.5%**.
  - **LLaMA 3.2 3B:** Vòng 1 TB **7.39 s**, ReAct TB **16.86 s** (4 ca), tổng TB **20.88 s**; VRAM **2289–2293 MiB**, GPU đỉnh **66–71 °C**, CPU đỉnh **64.0–79.3%**.
- **Benchmark 600 ca (150 Attack + 450 Normal, số đo 05/12/2026):** chi tiết xem `results/BAO_CAO_KET_QUA_600_CA_NHL.md`.
  - **Qwen 2.5 3B Hybrid:** Precision **100.0%**, Recall **90.0%**, F1 **0.947**, Accuracy **97.5%**, 0 FP, 0 UNKNOWN.
  - **LLaMA 3.2 3B Hybrid:** Precision **76.6%**, Recall **89.3%**, F1 **0.825**, Accuracy **70.2%**, 41 FP, 128 UNKNOWN/REVIEW.
