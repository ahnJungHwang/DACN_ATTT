# BÁO CÁO BÀI THỰC HÀNH TUẦN 6

**Môn học:** Đồ Án Chuyên Ngành An Toàn Thông Tin

| Họ và tên: | Nhan Huỳnh Lâm<br>Trần Minh Thắng | MSSV: | 2387700037<br>2387700063 |
| :--- | :--- | :--- | :--- |
| **Lớp:** | 23DATA1 | **Ngày thực hiện:** | 22/11/2026 |

---

# HỆ THỐNG GIÁM SÁT AN NINH WINDOWS EVENT LOG BẰNG AI LOCAL

### Triển khai và đánh giá Qwen 2.5 3B so với Llama 3.2 3B

---

# Phần làm của Thắng

## Tóm tắt

Tuần này nhóm em xử lý việc Recall giảm mạnh sau khi gộp code. Lần chạy thứ hai trên bộ 600 ca (18/11) cho thấy Qwen chỉ còn bắt được 48,0% ca tấn công, trong khi lần chạy đầu là 83,2%. Các việc đã làm gồm: tìm lỗi trong các luật đọc dòng lệnh, chuẩn hoá dòng lệnh trước khi so khớp, thêm chữ ký các công cụ tấn công phổ biến, viết bài kiểm thử, chạy lại Qwen trên bộ 600 ca và trên log tấn công thật, sửa dashboard SIEM để thấy rõ luật hay AI quyết định từng cảnh báo.

**Kết quả đạt được:**

- **Luật mạnh:** bắt được 77/150 ca tấn công của bộ 600 ca, trước khi sửa là 49/150. Không báo nhầm ca nào trong 694 ca bình thường của 5 bộ dữ liệu.
- **Bộ 600 ca (150 tấn công, 450 bình thường):** Qwen bắt được 108/150 ca tấn công (Recall 72,0%), báo động giả 0/450. Lần chạy thứ hai là 72/150 và 3/450.
- **Log tấn công thật:** hệ thống bắt được 10/14 ca, lần chạy 12/11 là 9/14. Bắt thêm Sliver C2 và Metasploit PsExec PowerShell nhưng mất ca password spray.
- **Kiểm thử:** 32 bài đều đạt, trong đó có 5 bài mới cho phần chữ ký.
- **Dashboard:** mỗi cảnh báo hiện nguồn quyết định (AI, luật + AI, hoặc luật khi AI không xác nhận) kèm mã MITRE.

**Phần chưa làm được:** bộ 600 ca đã được dùng để tìm lỗi nên Recall 72,0% chưa phải kết quả trên tập độc lập. Chưa có log hoạt động bình thường thu từ máy thật để đo báo động giả của hệ thống. Thư mục kết quả chạy lại chưa có trong repo.

---

## 1. Góp ý của thầy và tình trạng thực hiện

| STT | Yêu cầu | Đã làm trong tuần | Tình trạng |
| :---: | :--- | :--- | :--- |
| 1 | Lấy Security log làm nguồn chính, tập trung vào vận hành cảnh báo từ Windows tới Telegram | Giữ nguyên luồng Windows → server → n8n → Ollama → Telegram. Viết quy trình quay demo cho toàn luồng. Sửa dashboard SIEM để hiện luật hay AI quyết định từng cảnh báo | Đang làm |
| 2 | Pipeline chạy ổn định, không gửi trùng cảnh báo | Không thay đổi trong tuần | Xong phần code |
| 3 | Dữ liệu đánh giá phần lớn là log bình thường | Chạy lại bộ 600 ca (75% là ca bình thường). Kiểm tra luật mạnh trên 694 ca bình thường của 5 bộ dữ liệu | Xong bộ tự sinh, thiếu log bình thường thật |
| 4 | Bộ đánh giá có nhãn, lưu CSV từng ca trong repo | Có CSV từng ca của lần chạy thứ hai và lần chạy lại ngày 20/11 | Thư mục chạy lại chưa có trong repo |
| 5 | Bảng so sánh Qwen, Llama và một công cụ không dùng AI | Chạy DeepBlueCLI thật trên 278 file tấn công và 351 file bình thường. Chạy lại Qwen trên log tấn công thật | Thiếu Llama với code mới, Sigma chưa chạy thật |
| 6 | Số đo độ trễ từ lúc sinh sự kiện tới lúc nhận cảnh báo | Chưa đo lại | Cần đo lại, thêm mẫu |
| 7 | Dọn repo cho gọn, code để ở một thư mục chính | Không thay đổi trong tuần | Còn file thừa |

---

## 2. Sửa luật bỏ sót do dòng lệnh có đường dẫn

### 2.1. Nguyên nhân

So sánh hai lần chạy cho thấy bộ luật cũ chỉ bắt thêm được 1 trong 79 ca bị bỏ sót. Ca này hỏng vì luật UAC bypass tìm chữ `fodhelper.exe` trong khi chuỗi lệnh đã bị bỏ đuôi `.exe`. Rà các luật còn lại thì thấy cùng loại lỗi ở mọi luật đọc trường `CommandLine` của Event 4688:

- Luật tạo tài khoản tìm `net user ... /add`, còn log thật ghi `"C:\Windows\system32\net.exe" user ... /add`.
- Luật xoá nhật ký tìm `wevtutil cl`, còn log thật ghi `"C:\Windows\System32\wevtutil.exe" cl Security`.
- Dữ liệu tự sinh thường ghi lệnh ngắn gọn nên lỗi này không lộ ra trên các bộ cũ.

### 2.2. Cách sửa được áp dụng

- Chuẩn hoá dòng lệnh trước mọi luật: đổi chữ thường, gộp khoảng trắng, bỏ dấu ngoặc kép, đường dẫn và đuôi `.exe`. `"C:\Windows\system32\net.exe" user x /add` → `net user x /add`.
- Thêm 6 nhóm luật mạnh mới (mức rủi ro 80 đến 95) cho các công cụ tấn công phổ biến, xem bảng dưới.
- Mở rộng luật cũ: LaZagne, pwdump, secretsdump; tắt firewall bằng netsh; fltmc unload; sc config tắt WinDefend, Sysmon, EventLog; schtasks chạy file trong thư mục ai cũng ghi được hoặc netcat; bcdedit tắt recovery; Rubeus và lệnh Kerberoast; rundll32 chạy file từ thư mục tạm; Invoke-Portscan; UAC bypass qua eventvwr.

| Nhóm luật mới | Dấu hiệu chính | MITRE |
| :--- | :--- | :--- |
| Công cụ trinh sát, dò quyền | SharpHound, BloodHound, PowerView, Seatbelt, winPEAS, PowerUp, PrivescCheck | T1087 / T1069 / T1482 |
| Khai thác leo quyền | PrintNightmare (CVE-2021-1675, CVE-2021-34527), JuicyPotato, PrintSpoofer, GodPotato | T1068 |
| Xoá dấu vết, ẩn file | `fsutil usn deletejournal`; `attrib +h` trên file .exe, .dll, .ps1, .bat, .vbs | T1070 / T1564.001 |
| Sửa quyền file | `icacls /deny` với SYSTEM, Administrators, Everyone; `takeown` trong System32 | T1222.001 |
| Chiếm luồng thực thi | Ghi AppCertDlls, AppInit_DLLs, COM hijack trong `HKCU\...\CLSID\InprocServer32`; sdbinst | T1546 / T1574 |
| Reverse shell, đường hầm | TcpClient kèm GetStream và IEX; plink hoặc `ssh -R`; chisel, ngrok | T1095 / T1572 |

File sửa: `core/analyze.py`. Bài kiểm thử: `tests/test_signatures.py` (5 bài, đều đạt). Câu lệnh trong bài kiểm thử viết theo kiểu log thật (đường dẫn đầy đủ, ngoặc kép, viết hoa), không chép từ `data_benchmark`.

![Hình 1](images/anh3_test_signatures.png)
*Hình 1: Chạy `tests/test_signatures.py` (5 bài kiểm thử chữ ký và chuẩn hoá dòng lệnh): OK. (Chụp lại ngày 05/12/2026.)*

### 2.3. Kết quả

- Đếm riêng phần luật, không gọi mô hình: luật mạnh bắt 77/150 ca tấn công của bộ 600 ca, trước khi sửa là 49/150.
- Đây là luật mạnh của hệ thống, khác hai cấu hình luật mô phỏng (DeepBlueCLI, Sigma) ở phần của Lâm.
- Không báo nhầm ca bình thường nào: 0/694 ca (data_benchmark 450, data_normal_heavy 169, data100 54, data01 15, data 6).
- Chạy toàn bộ 32 bài kiểm thử ngày 22/11 (test_alerting 7, test_detection 18, test_event_store 2, test_signatures 5): đều đạt.

**Hạn chế:** luật mới được viết sau khi xem các ca bị bỏ sót của chính bộ 600 ca, nên bộ này không còn là tập kiểm tra độc lập. Nhiều luật nhận theo tên công cụ, kẻ tấn công đổi tên file là lọt.

---

## 3. Chạy lại Qwen 2.5 3B trên bộ 600 ca

### 3.1. Kết quả

| Chỉ số | Lần chạy 2 (18/11) | Chạy lại (20/11) |
| :--- | :---: | :---: |
| Bắt đúng tấn công (Recall) | 72/150 = 48,0% | 108/150 = 72,0% |
| Báo động giả trên ca bình thường | 3/450 = 0,7% | 0/450 = 0,0% |
| Precision | 96,0% | 100,0% |
| F1 | 0,640 | 0,837 |
| Accuracy | 86,3% | 93,0% |
| Không kết luận được (UNKNOWN) | 15 ca | 5 ca |

| Bài (50 ca tấn công mỗi bài) | Recall lần chạy 2 | Recall chạy lại |
| :--- | :---: | :---: |
| Bài 1: sự kiện đơn lẻ, chữ ký tĩnh | 30/50 = 60,0% | 49/50 = 98,0% |
| Bài 2: chuỗi sự kiện | 28/50 = 56,0% | 35/50 = 70,0% |
| Bài 3: ca biên, hành vi quản trị | 14/50 = 28,0% | 24/50 = 48,0% |

### 3.2. Nhận xét

- Phần lớn mức tăng đến từ luật. Trong các ca bắt đúng, số ca do chỉ luật quyết định tăng từ 28 lên 40, do luật và AI tăng từ 21 lên 37, do riêng AI tăng từ 23 lên 31.
- Vì vậy nhận định ở phần của Lâm (mục 2) rằng nguyên nhân chính nhiều khả năng nằm ở lớp AI cần điều chỉnh: sau khi sửa lỗi đọc dòng lệnh, hệ thống bắt thêm 36 ca, trong đó 28 ca có luật tham gia quyết định.
- 70 ca giả lập (nhóm `apt_chain_step` và `stealth_evasion_sample`) mới bắt được 29 ca, lần chạy thứ hai là 21. 80 ca tấn công còn lại bắt được 79, lần chạy thứ hai là 51.
- Bài 3 vẫn thấp nhất (48,0%).

**Giới hạn:** Recall 72,0% đo trên chính bộ dữ liệu đã dùng để tìm lỗi nên là số lạc quan. Mỗi cấu hình chạy một lần, chưa lặp. Thời gian xử lý trung vị 9,0 giây/ca. Kết quả nằm ở `results/benchmark600_luat_20112026/`, thư mục này bị `.gitignore` (dòng `results/*/`) nên chưa có trong repo. Llama chưa chạy lại với code mới.

---

## 4. Log tấn công thật

Chạy Qwen 3 lượt mỗi ca trên 14 ca tấn công thật (`eval_real/REAL_LOG_REPORT_qwen_20112026.md`):

- Hệ thống bắt 10/14 ca (71,4%). Riêng AI đúng 27/42 lượt (64,3%), chỉ luật mạnh 24/42 lượt (57,1%).
- Bắt thêm 2 ca so với lần chạy 12/11: Sliver C2 do luật nhận ra lệnh xoá nhật ký (T1070.001), Metasploit PsExec PowerShell do AI.
- Mất 1 ca: password spray, lần này AI kết luận NORMAL. Lần chạy 12/11 dùng code trước khi gộp bản update của Lâm (commit `c2e47ca`) nên chưa biết thay đổi nào gây ra.
- Vẫn bỏ sót 4 ca: Metasploit PsExec native, password spray, cài OpenSSH, bật OpenSSH (ca cuối trả UNKNOWN).
- Cả 14 ca cho cùng kết quả qua 3 lượt. 2 ca dùng các loại sự kiện mới thu thêm (7045, 4720, 4732) đều bắt được.

**Giới hạn:** bộ này chỉ có log tấn công nên chỉ đo được Recall, chưa đo được báo động giả.

---

## 5. Dashboard SIEM: hiện rõ luật hay AI quyết định

Server đã ghi nguồn quyết định (`decision_source`) của từng kết luận và gửi kèm tin Telegram, nhưng dashboard chưa nhận trường này. Mọi kết luận đều hiện dưới tên "Cảnh báo AI", kể cả ca do luật quyết định. Tuần này nhóm em sửa lại như sau:

- Mỗi cảnh báo có nhãn nguồn: **AI** (AI quyết định, luật không có dấu hiệu chắc chắn), **LUẬT + AI** (cả hai cùng kết luận), **LUẬT** kèm "AI không xác nhận" (luật bắt, AI không đồng ý nhưng hệ thống vẫn cảnh báo). Thẻ cảnh báo tách riêng dòng nhận định của AI, dòng dấu hiệu của luật và mã MITRE.
- Ô ALERT ở trang Tổng quan chia số theo nguồn. Với 60 kết quả gần nhất trong `results/` (31 ALERT, đều trên log thật): 3 ca AI, 25 ca luật + AI, 3 ca chỉ luật.
- Màn hình chờ gồm 4 bước: agent trên máy ảo, server nhận log, luật MITRE + Qwen, kết luận. Các bước sáng dần theo dữ liệu live; bước phân tích báo "đang phân tích" khi có sự kiện mới chưa có kết luận.
- Chế độ Lịch sử gắn nhãn nguồn dữ liệu cho từng dòng (log thật, mô phỏng, lab trước đây) và ghi rõ đây không phải số liệu đánh giá.
- Banner ALERT gom nguồn, mã MITRE, dòng AI và dòng luật. Nút "Xem chi tiết" mở đúng thẻ cảnh báo đó.

File sửa: `web/frontend/index.html`, `web/backend/siem.py` (thêm trường `source` khi ghi kết luận). Commit `3549410` ngày 22/11.

![Hình 2](images/anh2_commit_dashboard_3549410.png)
*Hình 2: Commit `3549410` (22/11/2026) sửa dashboard SIEM: `web/frontend/index.html` và `web/backend/siem.py`. (Chụp lại ngày 05/12/2026.)*

**Giới hạn:** mới kiểm tra trên trình duyệt bằng dữ liệu lịch sử và cảnh báo giả lập, chưa chạy với máy ảo thật. Mã bằng chứng (E0001, E0002…) chỉ là số thứ tự trong lô phân tích nên chưa liên kết được sang sự kiện tương ứng.

---

## 6. Hạn chế và kế hoạch tuần tới

- Đưa thư mục kết quả chạy lại lên repo bằng `git add -f` để nhóm em kiểm lại số liệu.
- Chạy hệ thống trên log Windows 10 bình thường đã thu (351 file) để đo báo động giả. Đây là phần còn thiếu của yêu cầu 3 và 5.
- Lập tập kiểm tra độc lập từ phần EVTX-ATTACK-SAMPLES chưa dùng, chốt nhãn trước khi chạy.
- Tìm nguyên nhân mất ca password spray trên log thật.
- Chạy lại Llama và đo lại độ trễ trên lab với code 20/11.
- Quay video demo theo quy trình đã viết, dùng dashboard mới với máy ảo thật.

---

# Phần làm của Lâm

## Tóm tắt

Benchmark 600 ca được chạy lại bằng code đã gộp bản update 14/11 (lần chạy 2). Qwen phát hiện 72/150 ca tấn công, F1 = 0,640 và ghi nhận 3/450 báo giả. Llama phát hiện 59/150 ca, không báo giả nhưng chuyển 146 ca sang UNKNOWN. Hai cấu hình luật mô phỏng cùng phát hiện 23/150 ca.

Nguồn: commit `85c3012` ngày 18/11 và `results/BAO_CAO_KET_QUA_600_CA_NHL.md`.

![Hình 3](images/anh1_commit_85c3012.png)
*Hình 3: Commit `85c3012` (18/11/2026) lưu kết quả benchmark 600 ca lần chạy 2: `comparison_details.csv`, `comparison_summary.csv`, `scenario_1..3_details.csv` và `BAO_CAO_KET_QUA_600_CA_NHL.md`. (Chụp lại ngày 05/12/2026.)*

---

## 1. Kết quả tổng hợp trên 600 ca

Benchmark gồm 600 ca tự sinh (150 tấn công, 450 lành tính), chia 3 bài. DeepBlueCLI và Sigma trong bảng là luật regex mô phỏng (`core/rule_baselines.py`), không phải công cụ thật.

| Chỉ số | Qwen 2.5 3B | Llama 3.2 3B | DeepBlueCLI (mô phỏng) | Sigma (mô phỏng) |
| :--- | :---: | :---: | :---: | :---: |
| TP / FN | 72 / 78 | 59 / 91 | 23 / 127 | 23 / 127 |
| FP | 3/450 | 0/450 | 0/450 | 0/450 |
| UNKNOWN | 15 | 146 | 0 | 0 |
| Recall | 48,0% | 39,3% | 15,3% | 15,3% |
| F1 | 0,640 | 0,565 | 0,266 | 0,266 |
| Accuracy | 86,3% | 70,7% | 78,8% | 78,8% |

---

## 2. Đối chiếu lần chạy 1 và lần chạy 2

| | Lần chạy 1 (code cũ) | Lần chạy 2 (code đã gộp) |
| :--- | :---: | :---: |
| Qwen: recall / báo giả | 83,2% (124/149) / 0 | 48,0% (72/150) / 3 |
| Llama: recall / báo giả | 100,0% (149/149) / 329 | 39,3% (59/150) / 0 |

- Lần chạy 2 không giữ các luật viết riêng cho bộ test của bản update. Bộ luật cũ chỉ bắt thêm được 1/79 ca bị bỏ sót, nên nguyên nhân chính nhiều khả năng nằm ở lớp AI. Điều này chưa được thử nghiệm xác nhận.
- 3 báo giả của Qwen đều là thao tác IT tạo tài khoản nhân viên mới (Event 4720).
- Sửa luật UAC bypass: so khớp `fodhelper` và `cmstp` thay vì `fodhelper.exe` và `cmstp.exe`, vì chuỗi lệnh đã được bỏ đuôi `.exe`.

---

## 3. DeepBlueCLI bản thật

- EVTX-ATTACK-SAMPLES: phát hiện 43/278 file tấn công (15,5%).
- Log Windows 10 lành tính: 3 file bị gắn cờ trên 351 file đã quét (0,85%), 1 file bị bỏ qua.
- Hai bộ dữ liệu này khác bộ 600 ca, nên không so trực tiếp với dòng DeepBlueCLI mô phỏng.

---

## 4. Độ tin cậy

- Dữ liệu tự sinh và luật do cùng nhóm xây dựng, cần thêm đánh giá trên log thật.
- Mỗi cấu hình chạy một lần, chưa lặp để đo độ biến thiên. Thời gian suy luận lần này bị phình do GPU nóng.
- Sigma chưa chạy bản thật ở bộ dữ liệu nào.

---

> **Ghi chú về hình:** PDF báo cáo tuần 6 không có ảnh chụp màn hình. Ba hình trên (đánh dấu "Chụp lại ngày 05/12/2026") được chụp lại từ repo (lịch sử commit và chạy lại bài kiểm thử), không phải ảnh tại thời điểm làm tuần 6.
