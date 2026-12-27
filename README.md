# WinLog SOC: AI Agent phân tích hành vi nguy hiểm từ Windows Event Log

Đồ án chuyên ngành An toàn thông tin, nhóm 3: Nhan Huỳnh Lâm, Trần Minh Thắng.

Hệ thống thu log Windows từ máy client, tìm dấu hiệu tấn công bằng luật tương quan theo MITRE ATT&CK, rồi dùng mô hình ngôn ngữ nhỏ **chạy hoàn toàn trên máy** (Qwen 2.5 3B qua Ollama) để đọc ngữ cảnh và giải thích. Cảnh báo hiện trên dashboard và gửi qua Telegram. Không gọi API AI bên ngoài.

## Luồng xử lý

```text
Client (client_agent.ps1)
   │  HTTPS, khoá API, ghim chứng chỉ
   ▼
Server FastAPI ──► lọc nhiễu ──► luật tương quan ──► Qwen vòng 1 (từng lô)
                                      │                    │ ALERT / UNKNOWN
                                      │                    ▼
                                      │              ReAct: tự chọn công cụ, tối đa 3 lần
                                      │              (cây tiến trình, lịch sử đăng nhập, MITRE)
                                      ▼                    │
                               gộp kết luận ◄──────────────┘
                                      │
                    SQLite ──► dashboard        n8n ──► Telegram (chỉ ALERT)
```

Luật mạnh luôn ra ALERT. Khi không có luật mạnh, AI quyết định, và kết luận của AI phải trích đúng mã sự kiện có trong log.

## Kết quả chính

**Log thật, 66 ca (15 tấn công, 51 cửa sổ bình thường)**, cùng mô hình, cùng dữ liệu:

| Cấu hình | Bắt đúng | Báo nhầm | F1 |
| :--- | :---: | :---: | :---: |
| Chỉ luật | 10/15 | 0/51 | **0,800** |
| Luật + Qwen, không ReAct | 11/15 | 7/51 | 0,667 |
| Luật + Qwen + ReAct (3 lần chạy) | 10/15 | 1–2/51 | 0,741–0,769 |

**Các bộ khác, chỉ dùng luật:** F1 0,944 trên 600 ca tự sinh (thêm Qwen: 0,947), nhưng chỉ 0,357 trên bộ ngoài gồm 84 ca.

- ReAct giảm được báo nhầm do AI tạo ra, nhưng AI chưa giúp phát hiện tốt hơn luật.
- Bộ 600 ca do nhóm sinh và đã dùng để chỉnh luật, nên con số trên bộ đó lạc quan.

Chi tiết và phân tích từng ca: [KET_QUA_BAT_TAT_REACT.md](Code%20Chinh/winlog-agent/eval_real/KET_QUA_BAT_TAT_REACT.md).

## Cài đặt và chạy

Cần Windows 10/11, Python 3.10 trở lên và [Ollama](https://ollama.com/download/windows). Nên có GPU NVIDIA từ 4 GB.

```powershell
cd "Code Chinh\winlog-agent"
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
ollama pull qwen2.5:3b-instruct-q4_K_M
copy .env.example .env      # điền API_TOKEN, Telegram nếu dùng
bat\run_server_https.bat    # dashboard: https://localhost:8443/dashboard
```

Phân tích thử một ca có sẵn, không cần server:

```powershell
.\.venv\Scripts\python.exe core\analyze.py --case case_mixed_02_bruteforce_to_backdoor
```

Nếu mỗi ca mất trên 30 giây, chạy `ollama ps`: cột PROCESSOR phải ghi GPU. Ghi `100% CPU` nghĩa là Ollama không nhận GPU, thường do bản cài bị thiếu file; cài lại Ollama.

**Demo:** chép `client_package/` sang máy ảo, chạy `setup_client.bat`, rồi `run_client.bat` và `run_demo.bat` (19 kịch bản). Xem [HUONG_DAN_DEMO.md](Code%20Chinh/winlog-agent/md/HUONG_DAN_DEMO.md). Cài đặt đầy đủ gồm n8n: [HUONG_DAN_CAI_DAT_VA_VAN_HANH.md](Code%20Chinh/winlog-agent/md/HUONG_DAN_CAI_DAT_VA_VAN_HANH.md).

**Kiểm thử:** `python -m unittest discover -s tests`

## Cấu trúc

| Thư mục (trong `Code Chinh/winlog-agent/`) | Nội dung |
| :--- | :--- |
| `core/` | Lọc nhiễu, luật, gọi mô hình (`analyze.py`), ReAct (`react_agent.py`), bộ đo |
| `app/`, `web/` | API server, dashboard, hàng đợi cảnh báo |
| `client_package/` | Agent thu log và kịch bản demo cho máy client |
| `eval_real/` | Đánh giá trên log thật, so với DeepBlueCLI và Hayabusa, thí nghiệm bật/tắt ReAct |
| `results/` | Kết quả đo |
| `tests/` | Kiểm thử tự động |

Nhật ký và báo cáo từng tuần: [NhatKyTuan/](NhatKyTuan/).

## Dữ liệu

Log gốc của máy thật không nằm trong repo vì có tên người dùng, tên máy và dòng lệnh. Mã băm để đối chiếu: `results/ma_bam_log_that.csv`.
