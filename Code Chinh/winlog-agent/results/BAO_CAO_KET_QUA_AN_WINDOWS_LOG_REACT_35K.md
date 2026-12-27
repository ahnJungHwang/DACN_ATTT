# Kết quả quét 35.758 sự kiện log máy thật (`An_Windows_Log_20261127_201830`)

> **Đính chính 27/12/2026.** Bản trước ghi ReAct "giảm báo động giả 24 lần" (từ 6,19–19,63% xuống 0,26%). Câu đó sai về phương pháp: các con số đến từ những máy khác nhau, nên không cho biết ReAct có tác dụng hay không. Bản trước cũng không nêu 47 lô lỗi của Qwen và tính cả UNKNOWN, ERROR vào độ đặc hiệu mà không nói rõ. Phép so đúng (bật và tắt ReAct trên cùng dữ liệu) nằm ở [eval_real/KET_QUA_BAT_TAT_REACT.md](../eval_real/KET_QUA_BAT_TAT_REACT.md).

## 1. Dữ liệu và cách chạy

- Máy trạm thường, 35.758 sự kiện Security và PowerShell, chia thành 1.160 lô.
- Google Colab Pro, GPU Tesla T4. Hệ thống gồm luật tương quan, AI vòng 1 và ReAct (3 công cụ, chỉ chạy khi vòng 1 ra ALERT).
- Log **chưa được gán nhãn từng lô**. Máy được coi là sạch, nên mọi ALERT tạm tính là báo nhầm. Không có Recall, Precision hay F1.

## 2. Kết quả

| Chỉ số | Qwen 2.5 3B + ReAct | Llama 3.2 3B + ReAct | DeepBlueCLI | Chỉ luật |
| :--- | :---: | :---: | :---: | :---: |
| NORMAL | 571 (49,22%) | 110 (9,48%) | 1.132 (97,59%) | 1.160 (100%) |
| UNKNOWN (không kết luận) | 539 (46,47%) | 1.046 (90,17%) | 0 | 0 |
| ERROR (JSON trả về bị cắt) | **47 (4,05%)** | **4 (0,34%)** | 0 | 0 |
| ALERT | 3 (0,26%) | 0 | 28 (2,41%) | 0 |
| **Tổng** | **1.160** | **1.160** | **1.160** | **1.160** |
| Lô vòng 1 nghi ngờ → ReAct hạ xuống NORMAL | 21 → 18 | 3 → 3 | – | – |
| Thời gian mỗi lô | 9,44 s | 4,77 s | 0,0013 s | 0,0002 s |

Độ đặc hiệu theo hai cách tính:

| Cách tính | Qwen | Llama |
| :--- | :---: | :---: |
| Không báo động = đúng (gồm cả UNKNOWN và ERROR) | 99,74% (1.157/1.160) | 100% (1.160/1.160) |
| Chỉ tính lô được xác nhận NORMAL | **49,22%** (571/1.160) | **9,48%** (110/1.160) |

## 3. Kết luận được và không kết luận được gì

- Hai mô hình ít báo động trên máy này, nhưng chủ yếu vì không kết luận: Qwen bỏ ngỏ gần một nửa số lô, Llama bỏ ngỏ 90%.
- ReAct hạ 18/21 lô nghi vấn. Chưa có nhãn nên không biết 18 lô đó đều được hạ đúng.
- Chỉ dùng luật cho 0 báo động với thời gian gần như bằng 0. Trên máy sạch này, AI không cải thiện số báo nhầm.
- Không so tỉ lệ ALERT của máy này với NHAN-LAM hay DENIA để suy ra tác dụng của ReAct.

## 4. Ba lô Qwen giữ lại cảnh báo

| Lô | Sự kiện trích dẫn | Lý do AI đưa ra | Nhận xét |
| :---: | :--- | :--- | :--- |
| 253 | E06813–E06825 | Nhiều đăng nhập thành công kèm đặc quyền cao | AI suy từ việc đăng nhập và gán đặc quyền, không nêu được lệnh hay công cụ tấn công nào |
| 445 | E12837–E12857 | Tài khoản người dùng đọc thông tin xác thực đã lưu nhiều lần | Cần người kiểm tra ứng dụng nào đã đọc Credential Manager |
| 730 | E21853–E21866 | Gán `SeAssignPrimaryTokenPrivilege` nhiều lần | Lý do AI đưa ra nói đặc quyền này được gán cho tài khoản SYSTEM |

Nguồn: `results/scan_hybrid_An_Windows_Log_20261127_201830_qwen.csv` và `_llama.csv`.
