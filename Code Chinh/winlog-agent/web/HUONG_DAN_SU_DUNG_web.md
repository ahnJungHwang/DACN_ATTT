# Hướng dẫn sử dụng thư mục `web/`

Giao diện web giám sát của AI Server, chia làm 2 phần:

```
web/
├── frontend/   index.html     -> trang SIEM (HTML/JS tĩnh) hiển thị trên trình duyệt
└── backend/    siem.py        -> API + luồng realtime cho trang SIEM (dùng với app.py)
                soc.py         -> hàng đợi cảnh báo + nút SOAR (bảng soc_alerts trong data/siem.db)
```

Thư mục `web/` **không chạy riêng**. Nó được gắn vào AI Server trong [`app/`](../app/HUONG_DAN_SU_DUNG_app.md). Muốn xem giao diện thì khởi động server, rồi mở trình duyệt:

```
https://<IP máy server>:8443/          (chạy trên chính máy server: https://127.0.0.1:8443/)
```

## `frontend/index.html` – trang SIEM

Trang hiển thị theo thời gian thực:
- **Overview:** tổng quan số sự kiện, số cảnh báo và các agent đang hoạt động.
- **Events:** các sự kiện Windows nhận được từ client.
- **Alerts:** các kết luận `ALERT` của AI kèm lý do.
- **Live Terminal:** toàn bộ nội dung server in ra màn hình, đẩy thẳng lên web.

Muốn sửa giao diện thì sửa file này. Không cần khởi động lại server, chỉ cần tải lại trang.

## `backend/siem.py` – backend của trang SIEM

Được `app/app.py` gắn vào bằng `siem.install(app)`.

| Địa chỉ | Chức năng |
|---|---|
| `GET /dashboard` | Trả về `web/frontend/index.html`. |
| `GET /api/state` | Trạng thái hiện tại: sự kiện, cảnh báo, agent, lịch sử. |
| `GET /api/stream` | Đẩy dữ liệu realtime (Server-Sent Events) cho trang web. |

- Sự kiện và cảnh báo được nạp lại từ `data/siem.db`. Vì vậy khởi động lại server vẫn còn thấy các cảnh báo cũ (Live và Mock Data cùng một nguồn).
- Nếu báo lỗi "Thiếu web/frontend/index.html", hãy kiểm tra file đó còn đúng chỗ không.

## Lưu ý

- `siem.py` và `soc.py` được `app/app.py` nạp qua `siem.install(app)`.
- Đang dùng bản `app.py` thì giao diện là **SIEM** (`siem.py` + `index.html`). `dashboard.py` (giao diện cũ) đã xoá; xem lại bằng git nếu cần.
