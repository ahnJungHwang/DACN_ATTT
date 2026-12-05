# 🎯 THƯ MỤC KỊCH BẢN DEMO THỰC CHIẾN (AI SOC LIVE DEMOS)

Thư mục này chứa toàn bộ các kịch bản mô phỏng tấn công và thử nghiệm lành tính phục vụ trình diễn trước Hội đồng và khách hàng.

---

## 📋 Danh sách các kịch bản:

| File thực thi | Tên kịch bản | Kỹ thuật MITRE ATT&CK | Hành vi mô phỏng | Phản ứng AI SOC |
| :--- | :--- | :--- | :--- | :--- |
| **`demo0_normal_benign.bat`** | Tác vụ Văn phòng Lành tính | Benign Activity | Mở Notepad, ping Gateway, gõ nhầm pass 1 lần | Phán quyết **NORMAL**, không báo Telegram (Triệt tiêu báo động giả) |
| **`demo1_bruteforce.bat`** | Dò quét Mật khẩu | T1110 (Brute Force) | 5 lần đăng nhập sai tài khoản admin trong 2 giây | Phán quyết **ALERT**, cảnh báo tấn công dò mật khẩu |
| **`demo2_powershell_c2.bat`** | PowerShell C2 Cradle | T1059.001 (PowerShell) | PowerShell tải payload từ xa qua WebClient / IEX | Phán quyết **ALERT**, trích xuất dòng lệnh độc hại |
| **`demo3_mimikatz.bat`** | Trích xuất Mật khẩu LSASS | T1003 (Credential Dumping) | Thực thi lệnh Sekurlsa::logonpasswords | Phán quyết **ALERT**, gán nhãn Đánh cắp thông tin xác thực |
| **`demo4_backdoor_admin.bat`** | Tạo Backdoor & Leo quyền | T1136 / T1098 | Tạo user lạ `support_backdoor` và add vào nhóm Administrators | Phán quyết **ALERT**, phát hiện leo thang đặc quyền |
| **`demo5_registry_persistence.bat`** | Duy trì Xâm nhập Run Key | T1547.001 (Registry Run) | Ghi đè khóa `HKCU\...\CurrentVersion\Run` | Phán quyết **ALERT**, phát hiện cơ chế Persistence |
| **`demo6_full_killchain.bat`** | Chuỗi Tấn công Tổng hợp APT | Full Cyber Kill Chain | Brute-force -> C2 -> Mimikatz -> Backdoor -> Registry Persistence | Phán quyết **ALERT**, tổng hợp chuỗi tấn công liên hoàn |
| **`demo7_lolbas_proxy.bat`** | LOLBAS certutil/bitsadmin | T1218 | Kỳ vọng **ALERT** |
| **`demo8_impair_defenses.bat`** | Tắt Defender + xoá Shadow Copy | T1562/T1490 | Kỳ vọng **ALERT** |
| **`demo9_schtasks_wmi.bat`** | Scheduled Task + WMI | T1053.005/T1047 | Kỳ vọng **ALERT** |
| **`demo10_hard_negative_react.bat`** | Ca biên khó (VS Code Base64, certutil -hashfile) | Hợp lệ | Kỳ vọng **NORMAL** |
| **`demo11_benign_msi_noi_bo.bat`** | IT cài MSI nội bộ | Hợp lệ | Kỳ vọng **NORMAL** |
| **`demo12_benign_msbuild.bat`** | Build dự án bằng MSBuild | Hợp lệ | Kỳ vọng **NORMAL** |
| **`demo13_benign_tao_tai_khoan.bat`** | IT tạo tài khoản nhân viên (không vào nhóm Admin) | Hợp lệ | Kỳ vọng **NORMAL** |
| **`demo14_benign_thu_muc_chia_se.bat`** | Thư mục chia sẻ nội bộ + robocopy | Hợp lệ | Kỳ vọng **NORMAL** |
| **`demo15_kerberoasting.bat`** | Kerberoasting | T1558.003 | Kỳ vọng **ALERT** |
| **`demo16_xoa_log_wevtutil.bat`** | Xoá nhật ký Security | T1070.001 | Kỳ vọng **ALERT** |
| **`demo17_reg_save_sam.bat`** | Dump SAM/SYSTEM bằng reg save | T1003.002 | Kỳ vọng **ALERT** |
| **`demo18_lolbin_msiexec_msbuild.bat`** | msiexec URL ngoài + MSBuild thư mục Public | T1218 | Kỳ vọng **ALERT** |

> Demo 11–18 (bổ sung 05/12/2026): các lệnh chỉ được **ghi ra** (Write-Output) trong ScriptBlock để sinh Event 4104/4688, không thực thi thật. Chưa kiểm tra kết quả AI trên máy thật; xem kết quả trên Server / Telegram.

---

## 🛠️ Công cụ hỗ trợ:
- **`simulate_attack.bat`**: Giao diện dòng lệnh tùy biến nâng cao (chọn kịch bản, số lần lặp, độ trễ).
- **`simulate_attack.ps1`**: PowerShell Engine cốt lõi sinh sự kiện Windows an toàn (không gây hại hệ điều hành).

> 💡 **Mẹo:** Bạn có thể chạy từng file `.bat` độc lập tại đây hoặc chạy menu tổng hợp `run_demo.bat` tại thư mục gốc.

