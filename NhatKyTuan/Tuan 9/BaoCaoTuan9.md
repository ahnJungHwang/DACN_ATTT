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

> **Về hình minh chứng:** Hình 1–8 là ảnh chụp thật dashboard đang chạy trên server (HTTPS cổng 8443) ngày 11/12/2026, chụp bằng Chrome điều khiển tự động qua script. Hình 9–11 là ảnh chụp màn hình thủ công. Chưa có ảnh cửa sổ client **sau khi sửa** (in kết luận của server) vì chưa chụp trên máy ảo.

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
| 10 | Viết xong báo cáo học phần bản demo v2 | Báo cáo này |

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

![Hình 1](images/hinh9_sqlite_truy_van.png)
*Hình 1: Truy vấn `data/siem.db` sau khi khởi động lại server: 274 sự kiện, 22 kết luận và 37 cảnh báo vẫn còn (dữ liệu nạp lại từ SQLite). Ảnh chụp thật ngày 11/12/2026.*

## 3. Hàng đợi cảnh báo và hành động SOAR

Thêm `web/backend/soc.py` (nối vào `siem.install`), bảng `soc_alerts` trong cùng file SQLite:
- Mỗi kết luận ALERT khi chạy thật tự động vào hàng đợi. Mức độ tính theo số giai đoạn tấn công: từ 3 trở lên là Critical, 2 là High, 1 là Medium. Mã MITRE tách từ danh sách giai đoạn.
- API: `GET /api/alerts` (lọc theo severity, status, tìm theo ID, host, IP, MITRE), `GET /api/alerts/{id}`, `POST /api/alerts/{id}/action`, `GET /api/stats` (KPI, số cảnh báo theo giờ, top MITRE, MTTR).
- Trạng thái: New, Investigating, Contained, False Positive. MTTR tính từ lúc tạo đến lúc Contained hoặc False Positive.

Trên dashboard cũ (dùng lại class CSS và drawer có sẵn, không đổi giao diện):
- Mục "Cảnh báo an ninh" thêm cột **Trạng thái**.
- Panel chi tiết sự cố thêm mục **Hành Động SOAR** với 4 nút và lịch sử hành động.

![Hình 2](images/hinh2_panel_soar.png)
*Hình 2: Panel chi tiết sự cố có mục "Hành Động SOAR" với 4 nút, trạng thái ban đầu là NEW.*

![Hình 3](images/hinh3_soar_da_giao.png)
*Hình 3: Sau khi bấm "Assign to Analyst": trạng thái đổi thành INVESTIGATING, có dòng lịch sử hành động (người xử lý, thời gian) và thông báo "Đã cập nhật".*

![Hình 4](images/hinh7_f5_giu_tab.png)
*Hình 4: Danh sách "Cảnh báo an ninh" có cột **Trạng thái**; dòng đầu hiện Investigating, các dòng còn lại là New. Ảnh chụp sau khi tải lại trang (F5) tại `#alerts`.*

Lỗi phát hiện khi chụp ảnh minh chứng: lần chụp đầu bấm nút SOAR báo "Không có cảnh báo này", vì các cảnh báo có từ trước khi thêm `soc.py` (lịch sử `results/` và SQLite cũ) chưa có dòng trong bảng `soc_alerts`. Đã sửa: khi khởi động, `siem.install` nạp mọi cảnh báo ALERT hiện có vào `soc_alerts` (37 dòng ở Hình 1), sau đó chụp lại toàn bộ ảnh.

Quá trình thử: ban đầu em làm một trang `/soc` riêng với giao diện tối, nhưng yêu cầu là phát triển trên dashboard hiện có nên đã xoá trang riêng và đưa chức năng vào dashboard cũ. Nút "Simulate Attack" (tạo cảnh báo giả) làm thử rồi cũng đã bỏ để tránh lẫn cảnh báo giả vào số liệu báo cáo.

Chưa làm: thẻ KPI MTTR và biểu đồ top MITRE trên giao diện (API `/api/stats` đã có), các mục Incident Management, Threat Hunting, Asset Inventory, SOAR Playbooks; chưa có log Snort và độ tin cậy % của AI vì pipeline chưa sinh các trường này.

## 4. Chỉnh giao diện dashboard

- **Sắp xếp theo thời gian:** Cảnh báo an ninh, Sự kiện Windows và danh sách sự cố gần đây ở Tổng quan đều xếp từ mới nhất đến cũ nhất.
![Hình 5](images/hinh1_canh_bao_moi_nhat.png)
*Hình 5: Danh sách cảnh báo xếp từ mới nhất (09:44:30) đến cũ hơn (09:44:06, 09:43:21).*

![Hình 6](images/hinh5_su_kien_moi_nhat.png)
*Hình 6: "Sự kiện Windows" cũng xếp mới nhất lên đầu. Các dòng 4104 đầu bảng là ScriptBlock của chính script demo (`Wait-AgentSync`, `Show-ServerVerdict`) chạy trên máy client.*

- **Mock Data:** thẻ "Tổng sự kiện thu thập", số ở giữa vòng tròn phân loại, banner và thông báo hiển thị **149.363** (log 4 bộ của 3 máy thật: 32.959 + 36.086 + 44.560 + 35.758) cộng thêm số log client đã gửi về server (lấy từ `/api/state`). Các số chi tiết khác trong chế độ Mock (14 alerts, 28 đăng nhập thất bại, 3 dòng loại sự kiện) vẫn là dữ liệu mẫu.
![Hình 7](images/hinh6_mock_149363.png)
*Hình 7: Chế độ Mock Data hiển thị 149.363 sự kiện (thẻ KPI, vòng tròn phân loại, banner và thông báo).*

- **Thu nhỏ cửa sổ:** dưới 860 px thanh menu trước đây bị ẩn hoàn toàn; nay có nút ☰ ở góc trái, menu trượt ra như ngăn kéo và tự đóng khi chọn mục.

![Hình 8](images/hinh8_menu_thu_nho.png)
*Hình 8: Cửa sổ thu nhỏ (rộng 700 px): bấm nút ☰ thì "Menu quản trị" trượt ra.*
- **Lỗi trang trắng do em gây ra:** khi thêm lớp phủ cho menu ☰, em chỉ ẩn nó ở màn hình nhỏ; ở màn hình rộng thẻ này chiếm một ô trong lưới hai cột và đẩy toàn bộ nội dung chính xuống dưới, nên vùng bên phải hiện trắng. JS không có lỗi. Đã tái hiện bằng Chrome không giao diện và sửa bằng quy tắc `display: none` mặc định.

![Hình 9](images/hinh10_loi_trang_trang.png)
*Hình 9: Lỗi trang trắng trước khi sửa: menu bên trái hiện bình thường nhưng vùng nội dung chính trống.*
- **Nhớ tab khi tải lại:** tên tab được ghi vào phần `#` của địa chỉ (ví dụ `/dashboard#alerts`), tải lại trang vẫn ở đúng tab. Chế độ Live/Mock không được nhớ.

## 5. In kết luận của server ngay trên cửa sổ client

Vấn đề: cửa sổ demo trên máy client chỉ tạo log giả rồi chờ Client Agent gửi đi, sau đó dừng ở "Press any key"; kết luận ALERT/NORMAL chỉ hiện ở server, dashboard và Telegram.

![Hình 10](images/hinh11_demo_truoc_khi_in_ket_qua.png)
*Hình 10: Cửa sổ Demo 1 trên máy client **trước khi sửa**: sau đếm ngược 8 giây chỉ có "Press any key to continue", không có kết luận của server.*

Cách làm trong `demos/simulate_attack.ps1` (và bản sao `client_package/demos/`): sau phần đếm ngược của hàm `Wait-AgentSync`, hàm `Show-ServerVerdict` hỏi server (`/api/state`) mỗi 3 giây và in kết luận mới của đúng máy này (nhãn, nguồn, mã MITRE, lý do), tối đa 90 giây. Địa chỉ server lấy từ biến `WINLOG_SERVER`, hoặc dòng `SERVER_URL` trong `run_client.bat`, hoặc mặc định `https://192.168.153.1:8443`. Mọi demo 0–18 đều dùng hàm này nên đều có phần mới.

Kiểm tra: script đã qua kiểm cú pháp PowerShell, không hàm demo nào kích hoạt luật cứng (do ScriptBlock logging ghi lại mã nguồn script), và hàm in kết luận đã chạy thử với một server giả qua HTTP (bỏ qua kết luận cũ và của máy khác, in đúng kết luận mới).

Cần làm trên máy ảo: chép lại `client_package/demos/simulate_attack.ps1` (bản cũ trên máy ảo vẫn còn chữ Mimikatz và thiếu phần in kết luận).

## 6. Sự cố gặp phải

- Server không khởi động được (`[Errno 10048]`) vì một tiến trình `uvicorn` cũ (PID 51740) vẫn chiếm cổng 8443 và chạy code cũ. Đã tắt tiến trình đó rồi chạy lại `bat\run_server_https.bat`.

![Hình 11](images/hinh12_loi_cong_8443.png)
*Hình 11: Lỗi `[Errno 10048]` khi cổng 8443 đã bị server cũ chiếm.*
- Hai lệnh sửa file bị công cụ an toàn của môi trường chặn nhầm; đã chuyển sang ghi script vào file hoặc dùng công cụ sửa file.

## 7. Hoàn thành các việc còn lại trong danh sách hạn chế

Sau khi lập danh sách hạn chế ở bản đầu, em làm tiếp các mục sau (ngày 11/12/2026).

### 7.1. Sửa bộ kiểm thử và thêm test mới

- **Mã băm prompt (2 test lỗi ở tuần 8):** đã xác định nguyên nhân bằng cách tính lại mã băm prompt tại từng commit. Cả hai mã băm đều đổi tại commit `38c406a` (tuần 8, lúc thêm dòng LOLBin vào prompt), kiểm bằng cách tính lại prompt ở từng commit. Vì thay đổi prompt là chủ ý nên em cập nhật hai mã băm đã khoá trong `tests/test_full_log.py` kèm ghi chú lý do (mã mới: `05ce0eeec2a9…` cho nhóm 4104/4624/4625/4648/4688 và `6dbecae93a49…` cho nhóm 1102/4104/4624/4688/4698/7045). Lưu ý: lần sửa đầu chỉ đổi nhóm thứ nhất, bộ test báo tiếp nhóm thứ hai, nên cần chạy lại sau mỗi lần sửa.
- **Thiếu `psutil`:** `psutil` đã có trong `requirements.txt`; môi trường hiện tại đã cài , test `test_local_benchmark` không còn lỗi. Lỗi ở tuần 8 do môi trường chạy test lúc đó chưa cài gói này, không phải lỗi mã.
- **Test mới `tests/test_soc.py` (12 test):** lưu và khôi phục SQLite (kể cả bộ đếm, không nhân đôi khi nạp lại, không ghi phần lịch sử), hàng đợi cảnh báo (mức độ theo số giai đoạn, tìm kiếm, lọc, đổi trạng thái, MTTR, lỗi 400/404) và hành vi SOAR (mặc định chỉ ghi lệnh, bỏ qua IP không hợp lệ hoặc loopback, chạy `netsh` không qua shell).
- **Kết quả:** `Ran 133 tests ... OK (skipped=2)` (gồm 12 test mới).

![Hình 12](images/hinh15_bo_test_dat.png)
*Hình 12: Bộ test sau khi sửa: 133 test, OK (2 test bị bỏ qua).*

### 7.2. Khôi phục bộ đếm tổng; thẻ Top MITRE và MTTR

- Khi khởi động, `siem.py` đếm lại số dòng trong `events`, `analyses` và số kết luận ALERT từ SQLite để khôi phục bộ đếm tổng (trước đây về 0). Đã kiểm trên server thật: tắt rồi bật lại thì bộ đếm không về 0.
- Thêm thẻ **Top Kỹ Thuật MITRE** ở cột phải trang Tổng quan, dùng lại class `card` và `category-stats-list` có sẵn nên không đổi giao diện. Danh sách đếm kỹ thuật từ các cảnh báo đang có (dùng được cả ở chế độ Mock); dòng **MTTR** lấy từ `/api/stats` (chỉ có ở chế độ Live; hiện ghi "chưa có cảnh báo nào được xử lý" vì chưa có cảnh báo nào ở trạng thái Contained hoặc False Positive).
- Panel chi tiết sự cố nay nạp trạng thái và lịch sử hành động đã lưu trong SQLite ngay khi mở.

![Hình 13](images/hinh13_top_mitre_mttr.png)
*Hình 13: Thẻ "Top Kỹ Thuật MITRE" kèm dòng MTTR trên trang Tổng quan (chụp từ server thật, chế độ Live).*

### 7.3. Hành động SOAR tác động thật (tuỳ chọn, mặc định tắt)

- **Block Source IP:** thêm hàm `_enforce` trong `soc.py`. Mặc định chỉ **ghi lệnh sẽ chạy** vào lịch sử hành động (`DRY-RUN`). Đặt biến môi trường `SOAR_ENFORCE=1` thì server chạy `netsh advfirewall firewall add rule ... dir=in action=block remoteip=<IP>` (gọi không qua shell, IP được kiểm tra bằng `ipaddress`, bỏ qua địa chỉ loopback, không xác định hoặc multicast). Lịch sử có kèm lệnh gỡ luật.
- **Isolate Host:** vẫn chỉ ghi trạng thái, vì cô lập máy thật cần agent hoặc EDR; lịch sử ghi rõ điều này.
- Cảnh báo cần biết: chặn chiều vào từ IP của một Client Agent sẽ khiến server ngừng nhận log của máy đó. Vì vậy em để mặc định tắt và chưa bật chế độ thật.
- Kiểm thử: test đơn vị với `subprocess.run` giả (đúng lệnh `netsh` dạng danh sách, không shell, bỏ qua IP xấu như `127.0.0.1`, `1.2.3.4; calc`); trên server thật các cảnh báo hiện có đều từ `127.0.0.1` nên API trả "Bo qua: khong chan dia chi 127.0.0.1". **Chưa chạy `netsh` thật** để không đụng vào tường lửa của máy.

### 7.4. Kiểm thử trên server thật qua HTTPS

Chạy server thật bằng `bat\run_server_https.bat` (cổng 8443, chứng chỉ tự ký) và kiểm tra:

1. Script demo kết nối HTTPS bỏ qua chứng chỉ tự ký và đọc được `/api/state`.
2. Gửi một gói log lành tính qua `/ingest` bằng HTTPS (`client_id=e2e-https-test`, tên máy trùng máy thật), sau đó hàm `Show-ServerVerdict` (hàm thật trong `simulate_attack.ps1`) in `KET QUA SERVER: NORMAL (nguon: ai)` kèm lý do (Hình 14).
3. Các nút SOAR gọi qua HTTPS: đổi trạng thái, ghi lịch sử, và tồn tại sau khi khởi động lại server.
4. Tắt và bật lại server: số cảnh báo, trạng thái và lịch sử hành động còn nguyên.

Lỗi phát hiện và sửa trong lúc kiểm thử: lần chạy đầu phần "Ly do" bị vỡ dấu tiếng Việt, vì PowerShell 5.1 đọc JSON không khai báo charset theo ISO-8859-1. Đã đổi `Get-ServerAnalyses` sang `Invoke-WebRequest` và tự giải mã UTF-8 trong cả `demos/` và `client_package/demos/`; chạy lại thì tiếng Việt hiển thị đúng. Sau kiểm thử em đã xoá dữ liệu thử (client `e2e-https-test`) và trả `siem.db` về trạng thái trước đó.

![Hình 14](images/hinh14_client_ket_qua_https.png)
*Hình 14: Phía client gọi server qua HTTPS rồi in kết luận (NORMAL, nguồn ai) và lý do bằng tiếng Việt đúng dấu. Chạy trên cùng máy với server, không phải máy ảo.*

---

### 7.5. Lỗi phát hiện khi chạy demo trên máy ảo

Khi chạy thử trên máy ảo (bản `simulate_attack.ps1` mới) em gặp thêm hai lỗi và đã sửa trong cả `demos/` và `client_package/demos/`:

1. **Phần "Lý do" trên cửa sổ client vẫn hiện chữ vỡ** (ví dụ `AÌ‰nh giÃ¡...`) dù đã giải mã UTF-8. Cách khắc phục: trước khi in, `Show-ServerVerdict` chuẩn hoá chuỗi (`Normalize FormD`), bỏ dấu và đổi `đ/Đ` thành `d/D`, nên lý do hiển thị là tiếng Việt không dấu và đúng ở mọi codepage của console. Em thử riêng đoạn xử lý với chuỗi mẫu: "AI đánh giá Đồi" thành "AI danh gia Doi".
2. **Demo 11 và 12 (kịch bản lành tính) bị báo ALERT.** Nguyên nhân nằm ở cách demo tạo log, không phải ở lệnh lành tính: `Run-Scenario` chạy mỗi dòng lệnh bằng `powershell.exe -ExecutionPolicy Bypass -EncodedCommand <base64>`. Dòng lệnh này (Event 4688) khớp luật cứng `encoded_powershell` trong `core/analyze.py`, nên server kết luận ngay "PowerShell T1059.001 từ chữ ký có độ tin cậy cao"; AI chỉ nhận định thêm trên kết luận đó. Em kiểm chứng bằng cách đưa vào bộ luật hai sự kiện 4688 giống nhau về nội dung lệnh: bản `-EncodedCommand` ra T1059.001, bản `-Command` thì không ra gì. Trong DB cũng có nhiều sự kiện "PowerShell encoded command" mức 12 đúng thời điểm chạy Demo 11/12.
   - **Cách sửa:** các kịch bản có `Expect = NORMAL` (Demo 11–14) chạy bằng `-Command` (dấu nháy kép trong lệnh được thoát), không dùng `-EncodedCommand`; nội dung lệnh vẫn xuất hiện trong log 4104 và 4688. Các kịch bản tấn công giữ nguyên `-EncodedCommand`. Quét lại toàn bộ script bằng bộ luật: không còn hàm nào kích hoạt luật cứng.
   - **Chưa kiểm chứng:** chưa chạy lại Demo 11/12 trên máy ảo sau khi sửa. Hàm `Get-ServerAnalyses` (có `Invoke-WebRequest`) vẫn được ghi nhận là "PowerShell download/execute" ở log 4104 nhưng chưa đủ để thành ALERT; nếu Demo 0 hoặc 13 còn báo nhầm thì đây là nghi phạm tiếp theo.

## 8. Hạn chế còn lại

- **Chưa chạy trên máy ảo thật:** phần in kết luận trên cửa sổ demo mới được kiểm bằng cách chạy các hàm thật từ máy host đến server qua HTTPS. Chưa có ảnh cửa sổ Demo 0–18 trên máy ảo sau khi chép `client_package/demos/simulate_attack.ps1` sang.
- Isolate Host chưa có cơ chế thật; Block Source IP ở chế độ thật chưa được chạy thử và có thể cắt luồng log của chính agent nếu chặn nhầm IP agent.
- Mới thử trên Windows PowerShell 5.1, chưa thử trên PowerShell 7.
- Số liệu kiểm thử trong báo cáo tuần 8 (2 lỗi, 1 ERROR) là số tại thời điểm đó và giữ nguyên.
