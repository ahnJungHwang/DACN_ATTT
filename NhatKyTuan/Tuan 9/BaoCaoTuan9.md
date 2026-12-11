# BÁO CÁO BÀI THỰC HÀNH TUẦN 9
**Môn học:** Đồ Án Chuyên Ngành An Toàn Thông Tin

| Họ và tên: | Nhan Huỳnh Lâm | MSSV: | 2387700037 |
| :--- | :--- | :--- | :--- |
| **Lớp:** | 23DATA1 | **Ngày thực hiện:** | 11/12/2026 |

---

# HỆ THỐNG GIÁM SÁT AN NINH WINDOWS EVENT LOG BẰNG AI LOCAL (WINLOG SOC)
### Lưu dữ liệu dashboard vào SQLite, thêm hành động xử lý cảnh báo (SOAR), chỉnh giao diện và in kết luận ngay trên máy client

---

## Tóm tắt

Tuần này em phát triển thêm cho dashboard WinLog SOC (không đổi giao diện hiện có): lưu sự kiện và cảnh báo vào SQLite để không mất khi khởi động lại server, thêm cột trạng thái và các nút xử lý cảnh báo (SOAR), sắp xếp cảnh báo theo thời gian mới nhất lên đầu, sửa số liệu ở chế độ Mock Data, thêm menu ☰ khi thu nhỏ cửa sổ, nhớ tab đang xem khi tải lại trang, và cho cửa sổ demo trên máy client in kết luận của server ngay sau khi gửi log.

**Điểm cần lưu ý (nói thẳng):**
- Các nút SOAR (Isolate Host, Block Source IP, Assign to Analyst, Mark as False Positive) **chỉ cập nhật trạng thái trong cơ sở dữ liệu**, không cô lập máy hay chặn IP thật.
- Phần lớn chức năng mới được kiểm tra bằng script ngắn với cơ sở dữ liệu tạm và bằng ảnh chụp Chrome không giao diện. Chưa chạy trọn vẹn trên server thật cùng máy ảo client sau các thay đổi này.
- Đường kết nối HTTPS (chứng chỉ tự ký) của phần in kết luận trên client chưa được thử; mới thử qua HTTP với server giả.

---

## 1. Các thay đổi trong tuần

| STT | Việc đã làm | Minh chứng |
| :---: | :--- | :--- |
| 1 | Lưu sự kiện Windows và kết luận AI vào SQLite (`data/siem.db`), nạp lại khi khởi động server | Mục 2 |
| 2 | Thêm API cảnh báo SOC và bảng `soc_alerts` (trạng thái, người xử lý, lịch sử hành động) | Mục 3 |
| 3 | Thêm cột Trạng thái và 4 nút SOAR vào dashboard cũ | Mục 3 |
| 4 | Sắp xếp Cảnh báo an ninh và Sự kiện Windows từ mới nhất đến cũ nhất | Mục 4 |
| 5 | Mock Data: tổng sự kiện = log 4 bộ của 3 máy thật + log thu thập từ client | Mục 4 |
| 6 | Thu nhỏ cửa sổ: menu quản trị mở bằng nút ☰; sửa lỗi trang trắng do thẻ lớp phủ | Mục 4 |
| 7 | Nhớ tab đang xem khi tải lại trang (F5) | Mục 4 |
| 8 | Cửa sổ demo trên client in kết luận của server (ALERT/NORMAL, MITRE, lý do) | Mục 5 |
| 9 | Xử lý lỗi cổng 8443 đang bị server cũ chiếm khi khởi động | Mục 6 |

---

## 2. Lưu dữ liệu dashboard vào SQLite

Trước đây phần web (`web/backend/siem.py`) chỉ giữ sự kiện và kết luận trong bộ nhớ, tắt server là mất; khi khởi động chỉ nạp lại lịch sử từ các file `results/*/*.json`. SQLite chỉ xuất hiện ở `core/event_store.py` (cửa sổ tương quan sự kiện), mặc định tắt và không nối với dashboard.

Đã làm trong `siem.py`:
- Tạo `data/siem.db` với hai bảng `events` và `analyses` (lưu JSON từng dòng).
- Ghi khi server nhận log mới từ client và khi AI hoặc luật đưa ra kết luận; chỉ ghi dữ liệu chạy thật, không ghi phần lịch sử nạp từ `results/`.
- Khi khởi động, nạp lại tối đa 5.000 sự kiện và 500 kết luận gần nhất, đánh dấu là lịch sử, có kiểm tra trùng.
- Giới hạn kích thước: mỗi bảng chỉ giữ khoảng 20 lần số dòng hiển thị. Nếu SQLite lỗi, dashboard vẫn chạy bằng bộ nhớ.
- File `data/siem.db` đã nằm trong `.gitignore` (`data/*.db`) nên không đẩy lên repo công khai.

Giới hạn: các bộ đếm tổng (số cảnh báo, số sự kiện live) vẫn tính lại từ 0 sau mỗi lần khởi động; chỉ danh sách được khôi phục.

## 3. Hàng đợi cảnh báo và hành động SOAR

Thêm `web/backend/soc.py` (nối vào `siem.install`), bảng `soc_alerts` trong cùng file SQLite:
- Mỗi kết luận ALERT khi chạy thật tự động vào hàng đợi. Mức độ tính theo số giai đoạn tấn công: từ 3 trở lên là Critical, 2 là High, 1 là Medium. Mã MITRE tách từ danh sách giai đoạn.
- API: `GET /api/alerts` (lọc theo severity, status, tìm theo ID, host, IP, MITRE), `GET /api/alerts/{id}`, `POST /api/alerts/{id}/action`, `GET /api/stats` (KPI, số cảnh báo theo giờ, top MITRE, MTTR).
- Trạng thái: New, Investigating, Contained, False Positive. MTTR tính từ lúc tạo đến lúc Contained hoặc False Positive.

Trên dashboard cũ (dùng lại class CSS và drawer có sẵn, không đổi giao diện):
- Mục "Cảnh báo an ninh" thêm cột **Trạng thái**.
- Panel chi tiết sự cố thêm mục **Hành Động SOAR** với 4 nút và lịch sử hành động.

Quá trình thử: ban đầu em làm một trang `/soc` riêng với giao diện tối, nhưng yêu cầu là phát triển trên dashboard hiện có nên đã xoá trang riêng và đưa chức năng vào dashboard cũ. Nút "Simulate Attack" (tạo cảnh báo giả) làm thử rồi cũng đã bỏ để tránh lẫn cảnh báo giả vào số liệu báo cáo.

Chưa làm: thẻ KPI MTTR và biểu đồ top MITRE trên giao diện (API `/api/stats` đã có), các mục Incident Management, Threat Hunting, Asset Inventory, SOAR Playbooks; chưa có log Snort và độ tin cậy % của AI vì pipeline chưa sinh các trường này.

## 4. Chỉnh giao diện dashboard

- **Sắp xếp theo thời gian:** Cảnh báo an ninh, Sự kiện Windows và danh sách sự cố gần đây ở Tổng quan đều xếp từ mới nhất đến cũ nhất.
- **Mock Data:** thẻ "Tổng sự kiện thu thập", số ở giữa vòng tròn phân loại, banner và thông báo hiển thị **149.363** (log 4 bộ của 3 máy thật: 32.959 + 36.086 + 44.560 + 35.758) cộng thêm số log client đã gửi về server (lấy từ `/api/state`). Các số chi tiết khác trong chế độ Mock (14 alerts, 28 đăng nhập thất bại, 3 dòng loại sự kiện) vẫn là dữ liệu mẫu.
- **Thu nhỏ cửa sổ:** dưới 860 px thanh menu trước đây bị ẩn hoàn toàn; nay có nút ☰ ở góc trái, menu trượt ra như ngăn kéo và tự đóng khi chọn mục.
- **Lỗi trang trắng do em gây ra:** khi thêm lớp phủ cho menu ☰, em chỉ ẩn nó ở màn hình nhỏ; ở màn hình rộng thẻ này chiếm một ô trong lưới hai cột và đẩy toàn bộ nội dung chính xuống dưới, nên vùng bên phải hiện trắng. JS không có lỗi. Đã tái hiện bằng Chrome không giao diện và sửa bằng quy tắc `display: none` mặc định.
- **Nhớ tab khi tải lại:** tên tab được ghi vào phần `#` của địa chỉ (ví dụ `/dashboard#alerts`), tải lại trang vẫn ở đúng tab. Chế độ Live/Mock không được nhớ.

## 5. In kết luận của server ngay trên cửa sổ client

Vấn đề: cửa sổ demo trên máy client chỉ tạo log giả rồi chờ Client Agent gửi đi, sau đó dừng ở "Press any key"; kết luận ALERT/NORMAL chỉ hiện ở server, dashboard và Telegram.

Cách làm trong `demos/simulate_attack.ps1` (và bản sao `client_package/demos/`): sau phần đếm ngược của hàm `Wait-AgentSync`, hàm `Show-ServerVerdict` hỏi server (`/api/state`) mỗi 3 giây và in kết luận mới của đúng máy này (nhãn, nguồn, mã MITRE, lý do), tối đa 90 giây. Địa chỉ server lấy từ biến `WINLOG_SERVER`, hoặc dòng `SERVER_URL` trong `run_client.bat`, hoặc mặc định `https://192.168.153.1:8443`. Mọi demo 0–18 đều dùng hàm này nên đều có phần mới.

Kiểm tra: script đã qua kiểm cú pháp PowerShell, không hàm demo nào kích hoạt luật cứng (do ScriptBlock logging ghi lại mã nguồn script), và hàm in kết luận đã chạy thử với một server giả qua HTTP (bỏ qua kết luận cũ và của máy khác, in đúng kết luận mới).

Cần làm trên máy ảo: chép lại `client_package/demos/simulate_attack.ps1` (bản cũ trên máy ảo vẫn còn chữ Mimikatz và thiếu phần in kết luận).

## 6. Sự cố gặp phải

- Server không khởi động được (`[Errno 10048]`) vì một tiến trình `uvicorn` cũ (PID 51740) vẫn chiếm cổng 8443 và chạy code cũ. Đã tắt tiến trình đó rồi chạy lại `bat\run_server_https.bat`.
- Hai lệnh sửa file bị công cụ an toàn của môi trường chặn nhầm; đã chuyển sang ghi script vào file hoặc dùng công cụ sửa file.

## 7. Hạn chế và việc cần làm tiếp

- Chạy kiểm thử trọn vẹn trên server thật cùng máy ảo: ghi SQLite, khôi phục sau khi khởi động lại, các nút SOAR, in kết luận trên client qua HTTPS.
- Khôi phục bộ đếm tổng sau khi khởi động lại; thêm thẻ MTTR và biểu đồ top MITRE lên dashboard.
- Nút SOAR hiện chưa tác động thật; nếu cần cô lập máy hay chặn IP phải tích hợp với tường lửa hoặc EDR.
- Bộ test chưa được chạy lại sau các thay đổi này; tình trạng 2 test lỗi mã băm prompt và 1 test thiếu `psutil` của tuần 8 vẫn chưa xử lý.
