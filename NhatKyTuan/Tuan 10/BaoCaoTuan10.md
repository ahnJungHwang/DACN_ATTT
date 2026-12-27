# BÁO CÁO BÀI THỰC HÀNH TUẦN 10 (TUẦN CUỐI) – TỔNG KẾT ĐỒ ÁN
**Môn học:** Đồ Án Chuyên Ngành An Toàn Thông Tin

| Họ và tên: | Nhan Huỳnh Lâm<br>Trần Minh Thắng | MSSV: | 2387700037<br>2387700063 |
| :--- | :--- | :--- | :--- |
| **Lớp:** | 23DATA1 | **Thời gian thực hiện:** | 14/12/2026 – 20/12/2026 |

---

# HỆ THỐNG GIÁM SÁT AN NINH WINDOWS EVENT LOG BẰNG AI LOCAL (WINLOG SOC)
### Bảo mật kênh truyền, hoàn thiện luồng demo và tổng kết 10 tuần thực hiện

---

## Tóm tắt

Đồ án xây dựng một hệ thống giám sát an ninh nhỏ (SIEM) cho Windows Event Log. Log được thu trên máy client, gửi về server qua HTTPS, ghép thành chuỗi sự kiện bằng luật tương quan, rồi đưa cho mô hình ngôn ngữ nhỏ Qwen 2.5 3B chạy cục bộ qua Ollama để phân loại NORMAL / ALERT / UNKNOWN kèm lý do và mã sự kiện làm bằng chứng. n8n điều phối luồng phân tích và gửi cảnh báo qua Telegram; dashboard WinLog SOC hiển thị sự kiện, cảnh báo và cho người vận hành xử lý cảnh báo (SOAR). Toàn bộ suy luận AI chạy trên máy, không gọi API AI bên ngoài.

Tuần cuối nhóm không thêm tính năng lớn mà tập trung làm hệ thống **an toàn hơn và chạy ổn định từ đầu đến cuối**: bắt buộc khoá API (API_TOKEN) cho cổng nhận log và các nút SOAR, client ghim chứng chỉ server, n8n chuyển tiếp khoá khi gọi lại server, dashboard chỉ đọc dữ liệu thật trong CSDL, cảnh báo đính kèm đúng sự kiện bằng chứng, dọn khoảng 1.500 dòng code thừa, và chạy lại toàn bộ luồng demo client → server → n8n → Telegram.

Ngày 27/12/2026, sau khi nhận góp ý phản biện, nhóm bổ sung vào báo cáo này: dòng "chỉ dùng luật" trong bảng 600 ca, số lô lỗi trên log máy thật, thí nghiệm bật và tắt ReAct (mục 12.4) và các hạn chế liên quan (mục 14). Nội dung công việc tuần 10 giữ nguyên.

**Kết quả của đồ án (cập nhật ngày 27/12/2026 sau phản biện):**

| Hạng mục | Kết quả |
| :--- | :--- |
| Mô hình chọn | Qwen 2.5 3B Instruct (Q4_K_M) kết hợp luật tương quan (Hybrid) |
| Log thật có nhãn, 66 ca (15 tấn công / 51 bình thường), **kết quả chính** | Chỉ dùng luật: F1 0,800, 0 báo nhầm; thêm Qwen, tắt ReAct: F1 0,667, 7 báo nhầm; bật ReAct (sau khi sửa lỗi JSON): F1 0,741–0,769, 1–2 báo nhầm |
| Bộ ngoài 84 ca (19 tấn công / 65 bình thường) | Chỉ dùng luật: F1 0,357; thêm Qwen, tắt ReAct: 0,400; bật ReAct: 0,357–0,414 |
| Bộ 600 ca tự sinh (150 tấn công / 450 bình thường) | Chỉ dùng luật: F1 0,944, 0 báo nhầm; thêm Qwen: F1 0,947, 0 báo nhầm (bắt thêm 1 ca); thêm Llama: F1 0,825, 41 báo nhầm. Bộ này đã dùng để chỉnh luật nên chỉ để tham khảo |
| Log máy thật (107 cửa sổ bình thường + 16 ca tấn công thật) | Chỉ dùng luật báo nhầm 0%, F1 0,769; Qwen 2,8%, F1 0,774; Llama 0,9%, F1 0,867; DeepBlueCLI bản thật 18,7%, F1 0,531 |
| Quét log 3 máy thật (149.363 sự kiện, 5.742 lô, Kaggle và Colab GPU T4) | Qwen Hybrid: ALERT 6,19% (NHAN-LAM), 17,9–19,6% (DENIA, máy có hành vi thật), 0,26% (An, có ReAct, còn 47 lô lỗi không kết luận được); Llama dưới 0,6% nhưng trả UNKNOWN cho 75–90% số lô |
| Demo đầu cuối tuần 10 | Brute force và C2 ra ALERT có tin Telegram; kịch bản bình thường ra NORMAL, không gửi tin; không còn lỗi 401/403/502 |
| Kiểm thử tự động | 140 test Python đạt (2 bỏ qua) ngày 20/12, 146 test đạt sau các sửa đổi ngày 27/12; test lịch âm `test_season.js` đạt |

**Điểm cần lưu ý:**
- Bộ 600 ca đã được dùng để tìm lỗi và chỉnh luật ở tuần 6 và tuần 8, nên F1 0,947 là con số lạc quan, không phải kết quả trên tập kiểm tra độc lập. Nhóm lấy bảng 66 ca log thật (mục 12.4) làm kết quả chính.
- Log bình thường thật mới thu từ một laptop; số ca tấn công thật được chấm còn ít (14–16 ca).
- Nút Isolate Host chỉ đổi trạng thái; Block/Unblock Source IP mặc định chỉ ghi lệnh (DRY-RUN), chưa chạy thật trên tường lửa.

---

# PHẦN A. CÔNG VIỆC TUẦN 10

## 1. Các thay đổi trong tuần

| STT | Ngày | Việc đã làm | Minh chứng |
| :---: | :---: | :--- | :---: |
| 1 | 15/12 | Bắt buộc khoá API (`X-Api-Key`) cho `/ingest` và nút SOAR; dashboard hỏi khoá một lần | Mục 2 |
| 2 | 15/12 | Client ghim chứng chỉ server (thumbprint) thay cho việc tin mọi chứng chỉ; báo lỗi 401 rõ ràng | Mục 2 |
| 3 | 15/12 | Sửa workflow n8n: chuyển tiếp khoá khi gọi lại server, timeout 600 giây | Mục 3 |
| 4 | 15/12 | Chế độ Live chỉ đọc `siem.db`; lưu độ tin cậy AI vào cảnh báo; xoá 37 cảnh báo cũ (có sao lưu) | Mục 4 |
| 5 | 15/12 | Dọn code: gộp 2 bản `client_agent.ps1`, xoá `dashboard.py` không dùng, bỏ 2 thư viện thừa | Mục 4 |
| 6 | 15/12 | Đồng bộ hiển thị giữa Microsoft Edge và Chrome | Mục 4 |
| 7 | 15/12 | Chạy lại toàn bộ demo client → server → n8n → Telegram; xử lý lỗi 401 trên máy ảo | Mục 5 |
| 8 | 20/12 | Cảnh báo SOC đính kèm đúng sự kiện bằng chứng AI trích dẫn | Mục 6 |
| 9 | 15–20/12 | Thêm `tests/test_ingest.py` và test bằng chứng; toàn bộ 140 test đạt | Mục 7 |

Các commit: `b698579` (15/12, 28 file, +348 / −1.836 dòng) và `0ac3413` (20/12). Một số thay đổi ngày 12–13/12 (commit `1ad58f1`) làm sau khi nộp báo cáo tuần 9 nên được ghi lại ở mục 8.

## 2. Bảo mật kênh truyền giữa client và server

**Vấn đề.** Trước tuần 10, ai biết địa chỉ server cũng có thể gửi log giả vào `/ingest` hoặc bấm nút SOAR qua API. Client thì chấp nhận mọi chứng chỉ HTTPS (`TrustAllCertsPolicy`), nên có thể bị giả mạo server trong mạng LAN.

**Cách làm.**
- **Khoá API:** server đọc `API_TOKEN` từ file `.env` (chuỗi ngẫu nhiên 32 ký tự, file này không đưa lên GitHub). Hàm `require_api_key` trong `web/backend/soc.py` so khoá trong header `X-Api-Key` bằng `hmac.compare_digest` (so trong thời gian không đổi để không lộ khoá qua thời gian phản hồi). Khoá áp dụng cho `POST /ingest` và `POST /api/alerts/{id}/action`. Nếu quên đặt khoá, server in cảnh báo khi khởi động.
- **Dashboard:** lần đầu bấm nút SOAR mà bị 401, trang hỏi khoá một lần, lưu vào trình duyệt rồi gửi lại.
- **Ghim chứng chỉ trên client:** `client_agent.ps1` thêm tham số `-ApiKey` và `-CertThumbprint`. Lớp `PinnedCertPolicy` chỉ chấp nhận chứng chỉ có đúng thumbprint của `cert.pem` trên server (CN=192.168.153.1). Không truyền thumbprint thì client chỉ in cảnh báo, để không làm hỏng máy cũ.
- **Thông báo lỗi rõ ràng:** khi server trả 401, client in `401 THIEU API_TOKEN` hoặc `401 SAI API_TOKEN` kèm cách sửa, thay vì một dòng lỗi chung chung.

**Kiểm tra với server tạm:**

| Trường hợp | Kết quả |
| :--- | :--- |
| Đúng chứng chỉ, đúng khoá | 200 OK |
| Sai khoá | 401 |
| Thiếu khoá | 401 |
| Sai chứng chỉ (server giả) | Client từ chối kết nối TLS |
| Không ghim chứng chỉ | Gửi được, có cảnh báo |

![Hình 1](images/hinh1_client_401.png)
*Hình 1: Client Agent thật (`client_agent.ps1`, có ghim chứng chỉ) chạy với khoá sai: kết nối HTTPS thành công nhưng mỗi lần gửi log đều bị từ chối và in rõ `401 SAI API_TOKEN` kèm cách sửa; agent giữ lại sự kiện để gửi lại ở chu kỳ sau. Chạy trên máy host tới server tạm cổng 8767, chụp ngày 20/12/2026.*

**Còn hở:** các API chỉ đọc (`GET /api/...`) và `/analyze` chưa yêu cầu khoá. File `client_package/run_client.bat` trên máy chứa khoá thật nên không được commit; bản trên GitHub để trống.

## 3. Sửa workflow n8n

Sau khi `/ingest` bắt buộc khoá, n8n gọi lại server (bước 2 của luồng phân tích) cũng bị 401 vì node HTTP Request không gửi khoá. Nhóm sửa trực tiếp workflow đang chạy (`My workflow 2`) bằng dòng lệnh n8n trong Docker, không sửa tay trên giao diện:

1. Sao lưu workflow ra `data/n8n_backup_20261215/`.
2. Thêm header `x-api-key = {{ $json.headers['x-api-key'] }}`: n8n lấy khoá từ chính yêu cầu server gửi sang webhook rồi gửi lại, nên khoá không phải lưu trong n8n.
3. Đặt timeout của node HTTP Request lên 600 giây, vì một lần phân tích có ReAct có thể mất hơn 1 phút.
4. `import:workflow` → `publish:workflow` → khởi động lại container `n8n`, rồi kiểm tra lại: đúng khoá thì 200, sai khoá thì 401.

![Hình 2](images/hinh2_n8n_http_request.png)
*Hình 2: Cấu hình node HTTP Request của workflow n8n đang chạy, xuất trực tiếp từ container `n8n` bằng `n8n export:workflow`: header `x-api-key` lấy từ yêu cầu của server, timeout 600.000 ms. Chụp ngày 20/12/2026.*

File `winlog_soc_workflow.json` trong repo được sửa tương ứng. Thông báo "No item to return was found" của n8n với kết luận NORMAL là bình thường (nhánh False của node If không gửi Telegram).

## 4. Dashboard chỉ dùng dữ liệu thật và dọn code

- **Live chỉ đọc CSDL:** bỏ phần nạp lịch sử từ các file `results/*.json` cũ. Chế độ Live và Mock đều đọc cùng `data/siem.db`, nên số liệu khớp nhau (đã đối chiếu: KPI 20 cảnh báo | 689 sự kiện | 32 cảnh báo SOC trên bản sao CSDL).
- **Lưu độ tin cậy AI** (`confidence`) vào bảng `soc_alerts` để hiện trong chi tiết cảnh báo.
- **Xoá 37 cảnh báo cũ** sinh từ dữ liệu thử trước tuần 9; trước khi xoá đã sao lưu `data/siem_backup_20261215.db`.
- **Dọn code thừa:** gộp hai bản `client_agent.ps1` (xoá bản trong `ps1/`, 386 dòng), xoá `web/backend/dashboard.py` (1.295 dòng, không còn được gọi), bỏ `lxml` và `python-docx` khỏi `requirements.txt`, rút `/api/stats` còn hai chỉ số dùng thật (cảnh báo 24 giờ và MTTR). Tài liệu hướng dẫn trong `bat/`, `ps1/`, `web/`, `md/`, `core/` được sửa theo.
- **Edge và Chrome:** so sánh dashboard trên Edge 159 và Chrome 158 bằng trình duyệt điều khiển tự động. Thêm `color-scheme` theo giao diện sáng/tối để thanh cuộn và ô nhập của Edge đổi màu đúng, sửa chữ trên banner Mock. Sau khi sửa, cả 16 trường hợp so sánh đều hiển thị giống nhau.

![Hình 3](images/hinh3_edge_chrome.png)
*Hình 3: Trang Tổng quan SOC ở chế độ Live trên Microsoft Edge 159 (trái) và Google Chrome 159 (phải), cùng kích thước cửa sổ 1440 × 900, hiển thị giống nhau. Chụp tự động ngày 20/12/2026 từ server tạm dùng bản sao CSDL.*

## 5. Chạy lại toàn bộ luồng demo

Chạy server tạm bằng bản sao CSDL, gửi log từ client qua HTTPS có khoá, đi qua n8n và Ollama:

| Bước | Kết quả |
| :--- | :--- |
| Heartbeat client | 200 OK |
| Kịch bản brute force | ALERT, có tin Telegram (khoảng 46,5 giây từ lúc gửi) |
| Kịch bản PowerShell tải mã C2 | ALERT, có tin Telegram |
| Kịch bản bình thường | NORMAL, không gửi Telegram |
| Lỗi 401 / 403 / 502 / 5xx | Không còn |

Có một lần ReAct (vòng thẩm định 2) trả JSON không hợp lệ; hệ thống giữ nhãn của vòng 1 và không dừng luồng.

**Sự cố 401 trên máy ảo.** Sau khi cấu hình, server vẫn thỉnh thoảng nhận 401 từ máy ảo 192.168.153.147. Liệt kê tiến trình PowerShell trên máy ảo thì thấy **3 agent chạy cùng lúc**: một agent cũ trong thư mục `agent7` không có khoá và hai bản trùng của `agent8`. Sau khi tắt hai tiến trình thừa, chỉ còn một agent có khoá và không còn 401. Bài học: trước khi demo cần kiểm tra chỉ có một agent đang chạy.

## 6. Cảnh báo đính kèm đúng sự kiện bằng chứng

**Vấn đề.** Khi xem chi tiết một cảnh báo Critical (MITRE T1021, T1047, T1110, T1569; AI trích dẫn E0001, E0002, E0004, E0005, E0007), phần log đính kèm lại là **5 sự kiện mới nhất của máy**, trong đó có 3 đoạn script 4104 của chính chương trình demo, không phải các sự kiện AI dùng làm bằng chứng.

**Cách sửa.** `app/app.py` đổi các mã E0001… (do `read_events` gán, cùng thứ tự với lúc AI phân tích) thành mã sự kiện trong SIEM rồi gửi kèm kết luận. `siem.record_verdict` chỉ đính kèm những sự kiện được trích dẫn (tối đa 50 để bản ghi không quá lớn); nếu không ghép được sự kiện nào thì vẫn lấy 5 sự kiện gần nhất như trước.

**Kiểm tra.** Hai test mới: lưu 7 sự kiện, trích dẫn 1 thì chi tiết cảnh báo chỉ có đúng sự kiện đó; luồng `/ingest` đầy đủ với AI trích dẫn E0001 thì cảnh báo chỉ chứa sự kiện 4625. Khi thử bỏ phần sửa, test báo lỗi, nghĩa là test bắt được lỗi thật. Các cảnh báo cũ trong CSDL giữ nguyên dữ liệu cũ; chỉ cảnh báo mới có bằng chứng đúng.

Kiểm tra thêm trên server tạm (bản sao CSDL, Qwen 2.5 3B phân tích thật, không gọi n8n): gửi kịch bản brute force rồi tạo tài khoản backdoor (`data01/case_mixed_02_bruteforce_to_backdoor`). Hệ thống ra cảnh báo Critical (T1110, T1078, T1136, T1098, T1033), AI trích dẫn E0001–E0008 và cảnh báo lưu đúng 8 sự kiện đó, không còn script 4104 của chương trình demo.

![Hình 4](images/hinh4_chi_tiet_canh_bao.png)
*Hình 4: Chi tiết cảnh báo mới trên dashboard (Edge): nguồn RULE+AI, mã MITRE, nhận định của bộ luật và AI (có ReAct), các nút SOAR và mã sự kiện bằng chứng E0001–E0008.*

![Hình 5](images/hinh5_kiem_tra_bang_chung.png)
*Hình 5: Đọc trực tiếp bảng `soc_alerts`: AI trích dẫn 8 bằng chứng và `raw_log` đính kèm đúng 8 sự kiện (5 lần 4625, một 4624, hai 4688 `net user` / `net localgroup`).*

## 7. Kiểm thử

- Thêm `tests/test_ingest.py`: kiểm tra log từ cả ba kênh (Security, PowerShell, System) được lưu và phân tích, heartbeat không có sự kiện, cổng `/ingest` từ chối khi thiếu hoặc sai khoá.
- Kết quả chạy `python -m unittest discover -s tests`: **Ran 140 tests … OK (skipped=2)**.
- `tests/test_season.js` (lịch âm 1900–2100 và quy tắc ngày lễ) đạt.

![Hình 6](images/hinh6_bo_test.png)
*Hình 6: Chạy bộ test ngày 20/12/2026: `Ran 140 tests ... OK (skipped=2)` và `test_season.js` đạt.*

## 8. Bổ sung ngày 12–13/12 (sau báo cáo tuần 9)

- **Giao diện theo mùa:** 8 dịp lễ Việt Nam (Tết Nguyên đán, Tết Dương lịch, Noel, 30/4–1/5–2/9–Giỗ Tổ, 8/3–20/10, 20/11, Trung Thu, Halloween), mỗi dịp 14 ngày. Âm lịch tính theo thuật toán Hồ Ngọc Đức với múi giờ +7 (lịch Việt Nam có năm lệch lịch Trung Quốc một ngày). Hiệu ứng chỉ dùng `transform`/`opacity` nên CPU máy yếu dùng khoảng 6–17% thay vì 50–96%; có nút tắt âm thanh.
- **Mock Data đọc từ CSDL** qua `/api/db`, bỏ file số liệu mẫu `mock-data.js` (330 dòng).
- **Nút Unblock Source IP** (gỡ luật tường lửa đã thêm, mặc định DRY-RUN); lưu thêm log kênh System vào CSDL; biểu đồ 7 ngày và 30 ngày.
- **Điện thoại:** thanh tiêu đề xuống dòng, ngăn chi tiết cảnh báo không tràn màn hình.

---

# PHẦN B. TỔNG KẾT ĐỒ ÁN

## 9. Mục tiêu ban đầu và mức độ hoàn thành

Mục tiêu đặt ra ở tuần 1: đọc log Windows, ghép các sự kiện liên quan, dùng mô hình ngôn ngữ nhỏ chạy cục bộ để phân tích; thử kịch bản dò mật khẩu và trường hợp trộn log bình thường với log tấn công; so sánh hai mô hình.

| Mục tiêu tuần 1 | Kết quả cuối kỳ | Mức độ |
| :--- | :--- | :---: |
| Thu log 4 Event ID (4624, 4625, 4688, 4104) | Agent thu 12 Event ID trên 3 kênh (Security, PowerShell, System), có bộ lọc nhiễu; đã thử mở rộng lên 25 Event ID | Vượt |
| Chạy AI cục bộ, không dùng API bên ngoài | Ollama chạy Qwen 2.5 3B / Llama 3.2 3B trên máy, có tạm dừng khi GPU ≥ 80°C | Đạt |
| Ghép log theo thời gian, tài khoản, phiên | Luật tương quan trong `core/analyze.py`, mỗi sự kiện có mã E0001… để AI trích dẫn | Đạt |
| Kết quả có nhãn, lý do, bằng chứng | NORMAL/ALERT/UNKNOWN kèm lý do, mã MITRE, mã bằng chứng; vòng ReAct thẩm định lại cảnh báo | Đạt |
| Trộn log bình thường và log tấn công | Có trong bộ 600 ca (Bài 2, Bài 3) và các demo 0–18 | Đạt |
| n8n và Telegram | Webhook → gọi server → If → Telegram, chống trùng cảnh báo | Đạt |
| Khoảng 50 ca đánh giá, so sánh 2 mô hình | 40 ca → 200 ca → 600 ca; thêm log máy thật và log tấn công thật; so với DeepBlueCLI, Hayabusa + Sigma bản thật | Vượt |
| (Phát sinh) Dashboard và xử lý cảnh báo | Dashboard WinLog SOC, hàng đợi cảnh báo, SOAR, lưu SQLite, khoá API | Thêm |

## 10. Kiến trúc cuối cùng

```
Máy client Windows                    Máy server (192.168.153.1)
┌───────────────────────┐  HTTPS     ┌──────────────────────────────────────────────┐
│ client_agent.ps1      │  + khoá    │ FastAPI (cổng 8443)                          │
│ - đọc 12 Event ID     │  + ghim    │  /ingest ──► lưu XML ──► webhook n8n         │
│ - lọc nhiễu           │  chứng chỉ │                             │                │
│ - gửi theo lô         │ ─────────► │  n8n ◄──────────────────────┘                │
└───────────────────────┘            │   └─► gọi lại /ingest ──► luật tương quan    │
                                     │                       └─► Qwen 2.5 3B (Ollama)│
                                     │                           + ReAct vòng 2     │
                                     │   kết luận ──► SQLite siem.db ──► Dashboard  │
                                     │            └─► n8n If ALERT ──► Telegram     │
                                     └──────────────────────────────────────────────┘
```

Cách chia việc giữa luật và AI: luật cứng bắt các dấu hiệu chắc chắn (chữ ký công cụ, chuỗi 4625 → 4624, LOLBin) và quyết định phần lớn khả năng phát hiện; AI đọc ngữ cảnh của các lô còn lại, giải thích bằng tiếng Việt và trích mã bằng chứng; vòng ReAct cho AI kiểm tra lại cảnh báo trước khi gửi để bớt báo nhầm. Số đo của từng lớp nằm ở mục 12.4.

## 11. Quá trình 10 tuần

| Tuần | Thời gian | Nội dung chính |
| :---: | :--- | :--- |
| 1 | 12/10 – 18/10 | Cơ sở lý thuyết (Event ID, tương quan, SLM), thiết kế giải pháp và kịch bản |
| 2 | 19/10 – 25/10 | Bật audit trên Windows, dựng workflow n8n và Telegram, kết nối client – server |
| 3 | 26/10 – 01/11 | Hướng dẫn triển khai và vận hành đầy đủ; logic phân lô, tương quan |
| 4 | 02/11 – 08/11 | Đánh giá 40 ca Qwen và Llama; lab HTTPS, sửa lỗi n8n gọi API, dashboard đầu tiên |
| 5 | 09/11 – 15/11 | Chống gửi trùng cảnh báo; bộ 200 ca đa số bình thường; benchmark 600 ca; so với DeepBlueCLI trên log tấn công thật |
| 6 | 16/11 – 22/11 | Tìm và sửa lỗi Recall tụt sau gộp code (chuẩn hoá dòng lệnh, chữ ký công cụ); dashboard hiện nguồn quyết định |
| 7 | 23/11 – 29/11 | Đo báo nhầm trên log máy thật, Hayabusa + Sigma bản thật; quét log 3 máy thật (149.363 sự kiện) trên Kaggle và Colab GPU T4; chốt chọn Qwen |
| 8 | 30/11 – 06/12 | Chạy lại 600 ca có đo nhiệt độ GPU, sinh lại 70 ca, luật LOLBin, mở rộng demo lên 19 kịch bản |
| 9 | 07/12 – 13/12 | Lưu dashboard vào SQLite, hàng đợi cảnh báo và SOAR, in kết luận trên client, giao diện theo mùa |
| 10 | 14/12 – 20/12 | Khoá API, ghim chứng chỉ, sửa n8n, dọn code, bằng chứng đúng, chạy lại demo đầu cuối, tổng kết |

## 12. Kết quả đánh giá chính

### 12.1. Bộ 600 ca tự sinh (lần chạy chốt tuần 8)

| Công cụ | TP | FN | FP | Precision | Recall | F1 | Accuracy | Giây/ca |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Qwen 2.5 3B (luật + AI) | 135 | 15 | 0 | 100% | 90,0% | 0,947 | 97,5% | 6,1 |
| Llama 3.2 3B (luật + AI) | 134 | 16 | 41 | 76,6% | 89,3% | 0,825 | 70,2% | 12,3 |
| Luật của nhóm (không AI, bổ sung 27/12) | 134 | 16 | 0 | 100% | 89,3% | 0,944 | 97,3% | ~0 |
| DeepBlueCLI (mô phỏng regex) | 48 | 102 | 0 | 100% | 32,0% | 0,485 | 83,0% | – |
| Sigma (mô phỏng regex) | 50 | 100 | 0 | 100% | 33,3% | 0,500 | 83,3% | – |

Recall của Qwen qua các lần chạy: 83,2% (lần 1) → 48,0% (sau gộp code, tuần 6) → 72,0% (sửa luật đọc dòng lệnh) → 90,0% (tuần 8). Phần lớn mức tăng đến từ luật và dữ liệu, không phải từ AI: chỉ dùng luật đã bắt 134/150 ca, thêm Qwen bắt thêm đúng 1 ca (F1 tăng 0,003) và mỗi ca chậm đi khoảng 6 giây.

### 12.2. Log máy thật và log tấn công thật (tuần 7, phần của Thắng)

107 cửa sổ 10 phút log bình thường của laptop thật và 16 ca tấn công thật (EVTX-ATTACK-SAMPLES):

| Công cụ | Bắt tấn công (14 ca chấm) | Báo nhầm (107 cửa sổ) | F1 (16 ca) |
| :--- | :---: | :---: | :---: |
| Qwen 2.5 3B (luật + AI) | 10/14 | 3 = 2,8% | 0,774 |
| Llama 3.2 3B (luật + AI) | 11/14 | 1 = 0,9% | 0,867 |
| Luật của nhóm (không AI) | 8/14 | 0 = 0,0% | 0,769 |
| DeepBlueCLI (bản thật) | 11/14 | 20 = 18,7% | 0,531 |
| Hayabusa + Sigma (bản thật) | 11/14 | 13 = 12,1% | 0,619 |

### 12.3. Quét log 3 máy thật trên Kaggle và Google Colab (149.363 sự kiện)

Ngoài phép đo theo cửa sổ ở mục 12.2, nhóm quét toàn bộ log Windows thật của 3 máy trạm (4 bộ log, **149.363 sự kiện, 5.742 lô**) bằng Qwen 2.5 3B và Llama 3.2 3B chạy Ollama trên GPU Tesla T4. Máy cá nhân chỉ có GPU 4 GB nên phần này chạy trên Kaggle (1 hoặc 2 × T4) và Google Colab Pro (1 × T4). Chi tiết và file kết quả từng lô nằm ở `results/log_mat_that.md`.

| Máy / bộ log | Thời gian log | Sự kiện | Lô | Nền tảng | Kịch bản |
| :--- | :--- | :---: | :---: | :--- | :--- |
| NHAN-LAM-LAPTOP (máy văn phòng) | đến 24/11/2026 | 32.959 | 1.406 | Kaggle, 1 × T4 | KB2 (Hybrid) và KB3 (thuần AI) |
| DENIA, bộ 212041 | 23–27/11/2026 | 36.086 | 1.309 | Kaggle, 2 × T4 | KB2 |
| DENIA, bộ 105824 | 19–28/11/2026 | 44.560 | 1.867 | Kaggle, 2 × T4 | KB2 |
| An (`DESKTOP-211A9TS`, máy trạm thường) | đến 27/11/2026 | 35.758 | 1.160 | Colab Pro, 1 × T4 | KB2 + ReAct, so với DeepBlueCLI và Rule-Only |
| **Tổng** | | **149.363** | **5.742** | | |

KB2 (Hybrid) = luật tương quan MITRE ATT&CK + AI + thẩm định vòng 2; KB3 = chỉ AI. Đơn vị đánh giá là lô (nhóm sự kiện liên tiếp).

**Kết quả Kịch bản 2 (Hybrid) trên từng bộ log:**

| Chỉ số | NHAN-LAM Qwen | NHAN-LAM Llama | DENIA 212041 Qwen | DENIA 212041 Llama | DENIA 105824 Qwen | DENIA 105824 Llama | An Qwen + ReAct | An Llama + ReAct |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| NORMAL | 61,7% | 9,9% | 53,0% | 13,5% | 65,6% | 24,8% | 49,2% | 9,5% |
| UNKNOWN | 26,2% | 89,4% | 25,7% | 86,3% | 15,6% | 74,6% | 46,5% | 90,2% |
| ERROR (không kết luận được) | 6,0% (84) | 0,7% (10) | 1,6% (21) | 0,1% (1) | 0,9% (16) | 0 | 4,1% (47) | 0,3% (4) |
| Luật cứng bắt | 0 | 0 | 0 | 0 | 5 | 5 | 0 | 0 |
| Vòng 2 / ReAct chặn | 9 | 2 | 7 | 87 | 6 | 106 | 18/21 | 3/3 |
| **ALERT cuối** | **87 (6,19%)** | **0** | **257 (19,6%)** | **3 (0,23%)** | **334 (17,9%)** | **11 (0,59%)** | **3 (0,26%)** | **0** |
| Giây / lô | 8,14 | 4,62 | 11,81 | 5,43 | 11,14 | 5,65 | 9,44 | 4,77 |
| Tổng thời gian (giờ:phút) | 3:11 | 1:48 | 4:18 | 1:59 | 5:47 | 2:56 | 3:02 | 1:32 |

Trên máy An, DeepBlueCLI bản gốc chạy trên cùng log cảnh báo 28 lô (2,41%), Rule-Only 0 lô, Qwen + ReAct 3 lô (0,26%).

**Nhận xét:**
- **Luật cứng không báo nhầm và bắt đúng hành vi thật:** chỉ kích hoạt ở bộ DENIA 105824 (5 lô, đêm 19–20/11): tắt Defender bằng `Set-MpPreference -DisableRealtimeMonitoring` (T1562.001), `scp`/`ssh` tạo Scheduled Task `LeakTest` chạy PowerShell `-ExecutionPolicy Bypass` (T1053.005), script phân tích mẫu chứa chuỗi API C2. Hai máy còn lại không có lô nào.
- **DENIA có hành vi thật nên không thể coi hết ALERT là báo nhầm:** máy này từng chạy bài thực hành an ninh và có nhiều đợt đăng nhập thất bại (4625, LogonType 3, T1110) vào `ADMIN`/`ADMINISTRATOR`, ví dụ lô #1724 có 13 lần liên tiếp. Cả hai mô hình đều cảnh báo các đợt này.
- **Qwen cảnh báo nhiều hơn Llama, nhưng Llama né kết luận:** Llama có ALERT dưới 0,6% vì trả UNKNOWN cho 75–90% số lô, tức là phần lớn không kết luận chứ không hẳn chính xác hơn. Qwen xác nhận NORMAL được 49–66% số lô.
- **Máy An có ALERT thấp nhất (0,26%) và có ReAct** (hạ 18/21 lô nghi vấn), thấp hơn DeepBlueCLI (2,41%). Đây là so sánh giữa các máy khác nhau, nên không kết luận được ReAct là nguyên nhân. Độ đặc hiệu của Qwen trên máy An là 99,74% nếu coi mọi lô không báo động là đúng (gồm cả UNKNOWN và ERROR), nhưng chỉ 49,22% nếu chỉ tính lô được xác nhận NORMAL. Phép đo bật và tắt ReAct trên cùng dữ liệu nằm ở mục 12.4.
- **Tốc độ:** Qwen 8–12 giây/lô, Llama 4,6–5,7 giây/lô; quét hết 149.363 sự kiện bằng hai mô hình mất khoảng 24 giờ GPU.

**Giới hạn:** các bộ log chưa có nhãn từng lô, nên chỉ có tỉ lệ ALERT, không có Recall, Precision hay F1. ALERT trên máy được coi là sạch (NHAN-LAM, An) tính là báo nhầm nhưng chưa có người kiểm lại từng lô. Lô ERROR là lô có JSON bị cắt hoặc quá thời gian chờ, tức là chưa được kết luận; Qwen có 16–84 lô lỗi mỗi bộ, Llama 0–10 lô. Số liệu chạy bằng code trước 05/12/2026, chưa có luật LOLBin và prompt mới.

### 12.4. Tác dụng của AI và ReAct trên log thật có nhãn (bổ sung ngày 27/12/2026)

Theo góp ý phản biện, nhóm chạy thí nghiệm bật và tắt ReAct trên cùng dữ liệu, cùng mô hình Qwen 2.5 3B, trên GPU 4 GB. Vòng 1 chỉ chạy một lần và mọi cấu hình dùng chung đầu ra đó, nên khác biệt giữa các dòng chỉ đến từ vòng 2. Chỉ ALERT được tính là báo động; Recall và F1 của bộ 66 ca tính trên đủ 15 ca tấn công (13 ca chấm điểm và 2 ca coverage).

| Cấu hình (66 ca: 15 tấn công, 51 bình thường) | TP | FN | FP | Precision | Recall | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Chỉ dùng luật | 10 | 5 | 0 | 100% | 66,7% | 0,800 |
| Luật + AI vòng 1 | 11 | 4 | 7 | 61,1% | 73,3% | 0,667 |
| Luật + AI + tự thẩm định (tắt ReAct) | 11 | 4 | 7 | 61,1% | 73,3% | 0,667 |
| Luật + AI + ReAct, trước khi sửa lỗi JSON | 10 | 5 | 5 | 66,7% | 66,7% | 0,667 |
| Luật + AI + ReAct, sau khi sửa, lần 1 | 10 | 5 | 1 | 90,9% | 66,7% | 0,769 |
| Luật + AI + ReAct, sau khi sửa, lần 2 và 3 | 10 | 5 | 2 | 83,3% | 66,7% | 0,741 |

Bộ thứ hai gồm 84 ca từ nguồn ngoài (EVTX-ATTACK-SAMPLES và log Windows 10 sạch của NextronSystems), nhãn được chốt trước khi chạy:

| Cấu hình (84 ca: 19 tấn công, 65 bình thường) | TP | FN | FP | Precision | Recall | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Chỉ dùng luật | 5 | 14 | 4 | 55,6% | 26,3% | 0,357 |
| Luật + AI, tắt ReAct | 6 | 13 | 5 | 54,5% | 31,6% | 0,400 |
| Luật + AI + ReAct, trước khi sửa lỗi JSON | 5 | 14 | 4 | 55,6% | 26,3% | 0,357 |
| Luật + AI + ReAct, sau khi sửa, lần 1 | 6 | 13 | 4 | 60,0% | 31,6% | 0,414 |
| Luật + AI + ReAct, sau khi sửa, lần 2 và 3 | 5 | 14 | 4 | 55,6% | 26,3% | 0,357 |

**Nhận xét:**

- **ReAct giảm báo nhầm của AI:** trên 66 ca, số cửa sổ bình thường bị báo nhầm giảm từ 7/51 xuống 1–2/51. So với khi tắt ReAct, có 5–6 ca đổi thành đúng và 1 ca đổi thành sai.
- **ReAct gỡ nhầm một ca tấn công:** `dbc_psattack` là ca duy nhất AI bắt thêm được so với luật, nhưng ReAct không tìm thấy bằng chứng đăng nhập nên kết luận bình thường ở cả 4 lần chạy.
- **AI chưa cải thiện khả năng phát hiện:** chỉ dùng luật vẫn có F1 cao nhất trên 66 ca (0,800). Không có ca nào ReAct kết luận đúng mà cả luật lẫn vòng 1 đều sai.
- **Luật yếu đi rõ trên dữ liệu ngoài:** F1 còn 0,357, so với 0,944 trên bộ 600 ca tự sinh. Ở lần chạy đạt 0,414, ca bắt thêm được giữ lại do ReAct lỗi JSON, không phải do ReAct kết luận đúng.
- **Vì sao AI báo nhầm:** 4/7 ca báo nhầm xuất phát từ sự kiện 4797 (kiểm tra tài khoản có mật khẩu trống) và 5382 (đọc Windows Vault), bị AI hiểu là dò hoặc đánh cắp mật khẩu. Hai loại này chỉ bật trong thí nghiệm 66 ca, hệ thống thật mặc định tắt.

**Giới hạn:** lỗi cắt JSON của ReAct được phát hiện và sửa sau khi xem kết quả trên chính hai bộ này, nên các dòng "sau khi sửa" có thể lạc quan. Số ca tấn công ít, chênh 1 ca chưa đủ để kết luận cấu hình nào tốt hơn. Lần đo ngày 24/11 cho F1 0,611 và 10/51 báo nhầm với Qwen; không so trực tiếp với bảng trên được vì khác phiên bản code và khác GPU. Chi tiết từng ca và vết gọi công cụ nằm ở `eval_real/KET_QUA_BAT_TAT_REACT.md`.

### 12.5. Lý do chọn Qwen 2.5 3B

1. F1 cao nhất trên bộ 600 ca và không báo nhầm ca bình thường nào.
2. Llama né kết luận khi đầu vào nhiều sự kiện nền: trên log 3 máy thật, Llama trả UNKNOWN cho 75–90% số lô; trên bộ 600 ca thì báo nhầm nhiều ở Bài 2.
3. Kết hợp luật (Hybrid) làm Qwen kết luận NORMAL chắc chắn hơn và giảm báo nhầm.
4. Qwen trích được mã bằng chứng, mã MITRE và giải thích bằng tiếng Việt, dễ đọc trên Telegram và dashboard.

Trên log máy thật đi đúng luồng 12 Event ID, Llama nhỉnh hơn Qwen về F1 (0,867 so với 0,774). Vì vậy kết luận chọn Qwen dựa trên tổng thể các phép đo, không phải mọi chỉ số. Đây là lựa chọn giữa hai mô hình; nếu chỉ xét khả năng phát hiện thì bộ luật không có AI vẫn cho F1 cao hơn trên 66 ca log thật (mục 12.4). Nhóm giữ Qwen để giải thích cảnh báo và trích bằng chứng cho người trực, nhưng chất lượng phần giải thích này chưa được đo.

## 13. Sản phẩm bàn giao

| Sản phẩm | Vị trí |
| :--- | :--- |
| Mã nguồn server, luật, AI | `Code Chinh/winlog-agent/` (`app/`, `core/`, `web/`) |
| Gói cài cho máy client | `client_package/` (agent, 19 kịch bản demo, cho phép Defender trên máy lab) |
| Workflow n8n | `winlog_soc_workflow.json` |
| Bộ dữ liệu và kết quả đánh giá | `results/` (600 ca, log thật), `eval_real/` (so sánh công cụ, thí nghiệm bật và tắt ReAct) |
| Kiểm thử tự động | `tests/` (146 test, ngày 27/12/2026) |
| Hướng dẫn cài đặt và vận hành | `md/HUONG_DAN_CAI_DAT_VA_VAN_HANH.md`, các file `HUONG_DAN_SU_DUNG_*.md` |
| Báo cáo tuần 1–10 | `NhatKyTuan/` |
| Kho mã | github.com/ahnJungHwang/DACN_ATTT (không chứa khoá API, chứng chỉ, CSDL; còn log máy thật cần gỡ, xem mục 14) |

## 14. Hạn chế còn lại

- **Đánh giá chưa độc lập hoàn toàn:** bộ 600 ca tự sinh và đã dùng để chỉnh luật; trong bộ ngoài 84 ca, 11/19 ca tấn công lấy từ file từng được cắt đoạn để sinh dữ liệu cũ và nhãn chưa có người kiểm chéo; số ca tấn công thật còn ít (15 và 19).
- **AI chưa cải thiện khả năng phát hiện:** trên 66 ca log thật, chỉ dùng luật có F1 cao nhất (0,800); chưa có ca nào ReAct kết luận đúng mà cả luật lẫn vòng 1 đều sai.
- **Phần lớn cấu hình chỉ chạy một lần**, riêng ReAct sau khi sửa được chạy lặp 3 lần; chưa chạy lại 149.363 sự kiện log 3 máy thật với code cuối, và các lô ALERT trên log thật chưa được kiểm tay từng lô.
- **Ca biên:** Demo 10 (VS Code chạy PowerShell `-EncodedCommand` hợp lệ) từng bị luật mạnh báo nhầm; ngày 27/12 luật đã được sửa để lệnh mã hoá chỉ đọc thông tin thành tín hiệu yếu, nhưng chưa chạy lại Demo 10 trên máy ảo. Trên bộ 600 ca, Qwen còn bỏ sót 15 ca, chủ yếu nhóm né tránh phòng thủ.
- **SOAR:** Isolate Host không có cơ chế thật; Block/Unblock IP chưa chạy thật và có thể cắt luồng log nếu chặn nhầm IP của agent.
- **Bảo mật:** các API chỉ đọc và `/analyze` chưa yêu cầu khoá; chứng chỉ tự ký; khoá API là một khoá chung cho mọi client.
- **Log máy thật trên kho mã:** log Security và PowerShell của 3 máy từng được đưa lên kho mã công khai. Nhóm đã bỏ các file này khỏi bản làm việc của git, nhưng chưa gỡ khỏi GitHub và lịch sử commit.
- **Fine-tune QLoRA** dự kiến ở tuần 7 chưa thực hiện.
- Mô hình 3B đôi khi trôi ngôn ngữ (lý do bằng tiếng Anh hoặc tiếng Trung) ở lô dài; ReAct đôi khi trả JSON lỗi (còn 5/75 cuộc điều tra sau khi sửa ngày 27/12); khi đó hệ thống quay về bước tự thẩm định.

## 15. Bài học kinh nghiệm

- **Bộ dữ liệu quyết định con số.** Bộ 40 ca ít ca bình thường cho Precision khoảng 96%; sang bộ đa số bình thường thì còn 52,2%. Muốn biết báo nhầm thật phải có log bình thường thật.
- **Luật và AI bổ sung cho nhau.** Luật cho độ chính xác cao nhưng bỏ sót; AI bắt thêm được rất ít ca và dễ báo nhầm. Trên 66 ca log thật, ghép thêm AI làm F1 giảm so với chỉ dùng luật; ReAct bù lại một phần bằng cách gỡ báo nhầm.
- **Sửa code phải chạy lại đánh giá.** Lần gộp code tuần 6 làm Recall tụt từ 83,2% xuống 48,0% mà không ai thấy cho đến khi chạy lại 600 ca.
- **Chính công cụ demo cũng sinh log.** ScriptBlock logging ghi cả mã nguồn script demo, khiến luật bắt nhầm chữ "Mimikatz" trong script, và `-EncodedCommand` của demo lành tính bị coi là tấn công.
- **Vận hành thật lộ lỗi mà test không thấy:** nhiều agent chạy cùng lúc, cổng bị tiến trình cũ chiếm, chữ tiếng Việt vỡ trên PowerShell 5.1, n8n không chuyển tiếp khoá.

## 16. Hướng phát triển

- Thu log bình thường từ nhiều máy và nhiều loại người dùng; chia tập dev/test ngay từ đầu và khoá prompt, luật trước khi chạy tập test.
- Fine-tune QLoRA cho Qwen 2.5 3B trên log đã ẩn danh; thử mô hình 7B nếu có GPU lớn hơn.
- Mỗi client một khoá riêng, có thể thu hồi; bắt khoá cho cả API chỉ đọc; dùng chứng chỉ do CA nội bộ cấp.
- SOAR thật: cô lập máy qua agent, chặn IP có danh sách loại trừ IP của agent và server.
- Thêm nguồn log: Sysmon, Snort/Suricata, log Linux; ánh xạ đầy đủ MITRE ATT&CK để làm Threat Hunting trên dashboard.

---

> **Về hình minh chứng:** Hình 1–6 là ảnh chụp thật ngày 20/12/2026: Hình 1, 2, 5, 6 là cửa sổ PowerShell chạy lệnh thật; Hình 3, 4 chụp tự động bằng Edge/Chrome không giao diện. Hình 1, 3, 4, 5 dùng server tạm (bản sao code và CSDL, cổng 8767, không gọi n8n nên không gửi Telegram) để không ghi dữ liệu thử vào CSDL thật. Chưa có ảnh tin Telegram của kịch bản brute force tuần 10 và chưa có ảnh chạy trên máy ảo client.
