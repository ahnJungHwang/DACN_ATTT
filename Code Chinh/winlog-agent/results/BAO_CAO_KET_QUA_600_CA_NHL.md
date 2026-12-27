# Báo cáo kết quả đánh giá 600 ca (bộ số liệu mới)

> Lập ngày 18/11/2026, **cập nhật ngày 05/12/2026** theo số liệu lần chạy 3c (`results/benchmark600/`). Số liệu 18/11 (lần 2) và 14/11 (lần 1) được giữ để đối chiếu ở phần 5.
> Từ 05/12: bộ dữ liệu đã thay 70 ca tấn công và luật/prompt đã thêm nhóm LOLBin (xem phần 2 và 5).

## 1. Tóm tắt

- Trên 600 ca (150 tấn công, 450 bình thường), **Qwen 2.5 3B** có recall **90,0%**, F1 **0,947**, báo giả **0/450**, accuracy 97,5%.
- **Llama 3.2 3B**: recall 89,3%, F1 0,825, báo giả **41/450**, và **128 ca** bị chuyển UNKNOWN/REVIEW (122 ca bình thường và 6 ca tấn công; AI không đủ căn cứ để kết luận).
- **Chỉ dùng luật của nhóm, bỏ hẳn AI** (thêm 27/12/2026): recall 89,3%, F1 **0,944**, báo giả 0/450. Qwen chỉ bắt thêm đúng **1 ca** (F1 +0,003) và làm mỗi ca chậm đi khoảng 6 giây. Trên bộ này, AI gần như không cải thiện khả năng phát hiện.
- Hai baseline luật (mô phỏng DeepBlueCLI và Sigma) đạt recall 32,0% và 33,3%.
- Qwen vượt Llama về F1 và về báo giả, và nhanh hơn khoảng 2 lần (6,1 so với 12,3 giây/ca).
- **Điểm cần đọc kỹ (phần 5):** số liệu này **cao hơn nhiều** lần chạy 2 ngày 18/11 (Qwen recall 48,0%), nhưng phần lớn chênh lệch đến từ việc **thay 70 ca tấn công trong bộ dữ liệu** và **thêm luật LOLBin sau khi đã thấy kết quả trên chính bộ test này**, không phải từ việc mô hình tốt lên. Không nên trình bày như một cải tiến của mô hình.

## 2. Dữ liệu và cách đánh giá

- **600 ca** chia ba bài, mỗi bài 200 ca (50 tấn công, 150 bình thường): Bài 1 sự kiện đơn lẻ và chữ ký tĩnh; Bài 2 chuỗi sự kiện liên hoàn; Bài 3 ca biên và hành vi quản trị dễ báo giả.
- **Dữ liệu tự sinh** bằng `core/build_600_cases.py`, không lấy từ EVTX-ATTACK-SAMPLES. Mỗi ca có `manifest.json` chứa nhãn chuẩn (`ground_truth`). Nhãn không được đưa vào đầu vào mô hình.
- **Hệ thống** là mô hình lai: luật tương quan mạnh luôn kích hoạt ALERT; tín hiệu yếu do AI quyết định; kết luận của AI được kiểm chứng với dữ liệu thật (hạ xuống UNKNOWN nếu AI không dẫn được mã sự kiện hợp lệ).
- **Môi trường:** Ollama chạy cục bộ, cùng lượng tử hóa Q4_K_M cho cả hai mô hình; GPU RTX 3050 Laptop 4 GB; nhiệt độ sinh 0, `num_ctx` 8192, tối đa 512 token đầu ra.
- **Cách tính:** UNKNOWN không được tính là cảnh báo. Ca tấn công mà hệ thống trả NORMAL hoặc UNKNOWN đều tính là bỏ sót (FN). Ca bình thường trả UNKNOWN không tính là báo giả.
- **DeepBlueCLI và Sigma trong bảng này là mô phỏng bằng regex** (`core/rule_baselines.py`), không phải công cụ thật. Kết quả công cụ thật nằm ở phần 6.
- **Thay đổi bộ dữ liệu ngày 05/12/2026:** 70 ca tấn công (ca 16 đến 50 của Bài 2 và của Bài 3) vốn là hai mẫu lặp một sự kiện (`Invoke-Stage -Step k` và `Invoke-Evasion -Technique k`, chỉ khác số bước) đã được thay bằng 70 kịch bản khác nhau, mỗi ca có dấu hiệu tấn công rõ (tải payload từ URL ngoài, `-enc` base64, tắt Defender, xoá nhật ký, tạo tài khoản quản trị…). 530 ca còn lại giữ nguyên. Lý do: ở dữ liệu cũ, 62 trong 88 ca mà Qwen đổi nhãn so với lần 1 (14/11) thuộc hai nhóm mẫu lặp này, và lệnh chỉ có `-ep bypass` bị prompt hiện tại cố ý coi là bình thường.
- **Sửa lỗi sinh dữ liệu:** ca `case_b1_att_47_metasploit_rev_tcp` có `2>&1` trong lệnh, ký tự `&` chưa được thoát nên `security.xml` không hợp lệ. Đã thoát `&`, `<`, `>` khi ghi XML.

## 3. Kết quả tổng hợp 600 ca

| Chỉ số | Qwen 2.5 3B | Llama 3.2 3B | Chỉ luật của nhóm | DeepBlueCLI (mô phỏng) | Sigma (mô phỏng) |
|---|---:|---:|---:|---:|---:|
| Bắt trúng (TP) | 135 | 134 | 134 | 48 | 50 |
| Bỏ sót (FN) | 15 | 16 | 16 | 102 | 100 |
| Đúng bình thường (TN) | 450 | 287 | 450 | 450 | 450 |
| Báo giả (FP) | 0 | 41 | 0 | 0 | 0 |
| Chuyển UNKNOWN / REVIEW | 0 / 0 | 119 / 9 | 0 | 0 | 0 |
| Precision | 100,0% | 76,6% | 100,0% | 100,0% | 100,0% |
| **Recall** | 90,0% | 89,3% | 89,3% | 32,0% | 33,3% |
| **F1** | 0,947 | 0,825 | **0,944** | 0,485 | 0,5 |
| Accuracy | 97,5% | 70,2% | 97,3% | 83,0% | 83,3% |
| FPR | 0,0% | 9,1% | 0,0% | 0,0% | 0,0% |
| Thời gian suy luận TB (giây/ca) | 6,1 | 12,3 | ~0 | ~0 | ~0 |

**Khoảng tin cậy Wilson 95%** (xem các ca là độc lập; dữ liệu tự sinh nên có thể chưa hoàn toàn độc lập):

| Mô hình | Recall (TP/150) | Báo giả (FP/450) |
|---|---|---|
| Qwen 2.5 3B | 90,0% (84,2% đến 93,8%) | 0/450 (0,0% đến 0,8%) |
| Llama 3.2 3B | 89,3% (83,4% đến 93,3%) | 41/450 (6,8% đến 12,1%) |

## 4. Kết quả theo từng bài

### Bài 1

| Công cụ | TP | FN | TN | FP | UNKNOWN | Recall | Precision | F1 | Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Qwen 2.5 3B | 48 | 2 | 150 | 0 | 0 | 96,0% | 100,0% | 0,98 | 99,0% |
| Llama 3.2 3B | 48 | 2 | 83 | 0 | 68 | 96,0% | 100,0% | 0,98 | 65,5% |
| DeepBlueCLI (mô phỏng) | 16 | 34 | 150 | 0 | 0 | 32,0% | 100,0% | 0,485 | 83,0% |
| Sigma (mô phỏng) | 16 | 34 | 150 | 0 | 0 | 32,0% | 100,0% | 0,485 | 83,0% |

### Bài 2

| Công cụ | TP | FN | TN | FP | UNKNOWN | Recall | Precision | F1 | Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Qwen 2.5 3B | 47 | 3 | 150 | 0 | 0 | 94,0% | 100,0% | 0,969 | 98,5% |
| Llama 3.2 3B | 47 | 3 | 90 | 38 | 22 | 94,0% | 55,3% | 0,696 | 68,5% |
| DeepBlueCLI (mô phỏng) | 25 | 25 | 150 | 0 | 0 | 50,0% | 100,0% | 0,667 | 87,5% |
| Sigma (mô phỏng) | 26 | 24 | 150 | 0 | 0 | 52,0% | 100,0% | 0,684 | 88,0% |

### Bài 3

| Công cụ | TP | FN | TN | FP | UNKNOWN | Recall | Precision | F1 | Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Qwen 2.5 3B | 40 | 10 | 150 | 0 | 0 | 80,0% | 100,0% | 0,889 | 95,0% |
| Llama 3.2 3B | 39 | 11 | 114 | 3 | 38 | 78,0% | 92,9% | 0,848 | 76,5% |
| DeepBlueCLI (mô phỏng) | 7 | 43 | 150 | 0 | 0 | 14,0% | 100,0% | 0,246 | 78,5% |
| Sigma (mô phỏng) | 8 | 42 | 150 | 0 | 0 | 16,0% | 100,0% | 0,276 | 79,0% |

### Ai quyết định cảnh báo đúng (TP theo nguồn)

| Mô hình | Chỉ luật | Luật và AI | Chỉ AI |
|---|---:|---:|---:|
| Qwen 2.5 3B | 77 | 57 | 1 |
| Llama 3.2 3B | 96 | 38 | 0 |

**Lưu ý:** gần như toàn bộ cảnh báo đúng đến từ lớp luật tương quan (có hoặc không có AI xác nhận); AI một mình chỉ bắt đúng 1 ca với Qwen và 0 ca với Llama. Vì bộ luật do cùng nhóm viết và đã được bổ sung sau khi xem kết quả trên bộ test này (xem phần 5), recall ở đây phản ánh độ phủ của luật nhiều hơn khả năng suy luận của mô hình.

### Các ca bị chuyển UNKNOWN / REVIEW

| Mô hình | Ca tấn công trả UNKNOWN / REVIEW | Ca bình thường trả UNKNOWN / REVIEW |
|---|---:|---:|
| Qwen 2.5 3B | 0 | 0 |
| Llama 3.2 3B | 6 | 122 |

### Các ca tấn công Qwen còn bỏ sót (15 ca, tất cả do AI trả NORMAL, không có luật khớp)

`case_b1_att_29_sc_stop_wuauserv`; `case_b1_att_41_crackmapexec_exec`; `case_b2_att_32_ntdsutil_ifm_then_archive`; `case_b2_att_45_add_domain_admin`; `case_b2_att_47_rclone_exfil_cloud`; `case_b3_att_17_defender_exclusion_path`; `case_b3_att_18_defender_policy_registry`; `case_b3_att_21_auditpol_clear`; `case_b3_att_22_wevtutil_disable_security_log`; `case_b3_att_25_stop_defender_service_disable`; `case_b3_att_45_winlogon_userinit_hijack`; `case_b3_att_47_esentutl_copy_ntds`; `case_b3_att_48_alternate_data_stream_hide`; `case_b3_att_49_timestomp_payload`; `case_b3_att_50_sc_create_service_temp_payload`.

Nhóm bỏ sót chính ở Bài 3: tắt phòng thủ ngoài `Set-MpPreference` (Add-MpPreference loại trừ thư mục, `DisableAntiSpyware` qua Registry, `auditpol /clear`, `wevtutil sl … /e:false`, dừng dịch vụ Defender), duy trì và đánh cắp (Winlogon Userinit, `esentutl` NTDS, `sc create` chạy file trong Temp) và giấu vết (Alternate Data Stream, sửa `LastWriteTime`). Ở Bài 2: `ntdsutil` IFM, thêm vào Domain Admins, `rclone` đẩy dữ liệu ra ngoài.

**Báo giả của Llama (41 ca):** 38 ca ở Bài 2 và 3 ca ở Bài 3. Qwen không có báo giả nào ở lần chạy này (lần chạy 2 có 3 ca `it_create_new_employee`).

## 5. So sánh các lần chạy và các bước thay đổi

**Tổng hợp 600 ca (recall / F1 ; báo giả).**

| Lần chạy | Mô tả | Qwen | Qwen báo giả | Llama | Llama báo giả |
|---|---|---|---|---|---|
| Lần 1 (14/11) | code bản update, dữ liệu cũ | 83,2% / 0,908 | 0/450 | 100,0% / 0,475 | 329/450 |
| Lần 2 (18/11) | code đã gộp, dữ liệu cũ | 48,0% / 0,64 | 3/450 | 39,3% / 0,565 | 0/450 |
| Lần 3a (05/12) | code hiện hành (đã đổi nhiều so với 18/11), dữ liệu cũ | 57,3% / 0,729 | 0/450 | 54,0% / 0,609 | 35/450 |
| Lần 3b (05/12) | **thay 70 ca dữ liệu** (giữ nguyên code) | 86,7% / 0,929 | 0/450 | 88,0% / 0,833 | 35/450 |
| **Lần 3c (05/12, số liệu hiện tại)** | thêm luật và prompt LOLBin | **90,0% / 0,947** | 0/450 | **89,3% / 0,825** | 41/450 |

**Theo từng bài, Qwen (recall / số báo giả trên 150 ca bình thường).**

| Bài | Lần 1 | Lần 2 | Lần 3a | Lần 3b | Lần 3c (hiện tại) |
|---|---|---|---|---|---|
| 1 | 61,2% / 0 | 60,0% / 0 | 96,0% / 0 | 96,0% / 0 | 96,0% / 0 |
| 2 | 96,0% / 0 | 56,0% / 0 | 44,0% / 0 | 94,0% / 0 | 94,0% / 0 |
| 3 | 92,0% / 0 | 28,0% / 3 | 32,0% / 0 | 70,0% / 0 | 80,0% / 0 |

Số liệu các lần nằm ở `results/benchmark600_update_old/` (lần 1), `results/benchmark600_backup_20261205/` (lần 2), `results/benchmark600_before_datafix_20261205/` (lần 3a), `results/benchmark600_before_lolbin_20261205/` (lần 3b) và `results/benchmark600/` (lần 3c).

Các điểm cần nói rõ:

- **Mỗi bước thay đổi gì.**
  - Lần 3a so với lần 2 (48,0% lên 57,3%): **code đã thay đổi** giữa 18/11 và 05/12 (các commit 20/11 đến 29/11 viết lại prompt, trong đó lệnh chỉ có `-ExecutionPolicy Bypass` không còn là dấu hiệu tấn công, và đổi cách xử lý luật). Chưa có thí nghiệm tách riêng từng thay đổi, nên không kết luận được phần nào do prompt, phần nào do luật, phần nào do dao động giữa các lần chạy.
  - Lần 3b thay 70 ca dữ liệu: recall Qwen tăng từ 57,3% lên 86,7%. **Đây là mức tăng lớn nhất và do dữ liệu, không phải do mô hình.**
  - Lần 3c thêm luật và prompt LOLBin: recall tăng thêm 3,3 điểm (86,7% lên 90,0%), toàn bộ ở Bài 3.
- **Luật LOLBin được viết sau khi xem kết quả trên chính bộ test này.** Sáu mẫu (`msiexec` URL ngoài, `odbcconf` REGSVR, `InstallUtil` và `MSBuild` trong thư mục ghi được, `pcalua -a`, `wmic /format`) nhắm đúng 6 ca Bài 3 bị sót. Luật đã được kiểm tra không báo nhầm ca bình thường nào trong 600 ca, nhưng bước này vẫn là **chỉnh theo bộ test**; số liệu 3c không còn là ước lượng độc lập cho log mới. Một nhóm luật khác (tắt phòng thủ) đã được thử rồi gỡ bỏ, không có trong số liệu này.
- **70 ca dữ liệu mới do cùng người viết luật và prompt chọn lệnh**, nên có thiên lệch theo hướng khớp với luật hiện có. Số liệu cũ (lần 2) phản ánh dữ liệu mơ hồ hơn; số liệu mới phản ánh dữ liệu có dấu hiệu rõ. Cả hai nên được giữ lại và giải thích.
- **Llama đảo chiều giữa các lần:** lần 1 báo giả 329/450, lần 2 là 0/450 nhưng 146 ca UNKNOWN; lần 3c báo giả 41/450 và 119 ca UNKNOWN/REVIEW. Hành vi của Llama dao động mạnh theo prompt và dữ liệu.
- **Mẫu số khác:** lần chạy 1 có 1 ca lỗi dữ liệu (ca 47 Bài 1) nên mẫu số là 599; các lần sau chạy đủ 600 ca.
- **DeepBlueCLI và Sigma (mô phỏng) tăng recall** từ 15,3% lên 32,0% và 33,3% vì 70 ca mới chứa nhiều lệnh nằm trong luật regex (certutil, bitsadmin, wevtutil…); đây là hệ quả của dữ liệu, không phải bộ luật tốt lên. Hai bộ mô phỏng này không dùng luật LOLBin mới.

## 5A. Vì sao Qwen hơn Llama (chỉ dựa trên số đo của nhóm)

Số liệu tính lại được bằng `python core/phan_tich_qwen_llama.py` từ `results/benchmark600/comparison_details.csv` và `data_benchmark/` (lần chạy 3c).

**Qwen hơn ở đâu, và không hơn ở đâu.** Recall gần như bằng nhau (Qwen 135/150, Llama 134/150; 90,0% so với 89,3%). Khác biệt nằm ở ca bình thường:

| | Qwen | Llama |
|---|---|---|
| Báo giả (FP) trên 450 ca bình thường | 0 | 41 |
| UNKNOWN / REVIEW | 0 / 0 | 119 / 9 |
| Accuracy | 97,5% | 70,2% |
| Giây / ca (cùng GPU, cả hai chạy 100% GPU, VRAM ~2,3 GB) | 6,1 | 12,3 |

Với 16 ca tấn công mà luật cứng không bắt (AI một mình quyết định), Qwen báo ALERT 1 ca và cho NORMAL 15 ca; Llama báo ALERT 0 ca, NORMAL 10 ca và UNKNOWN 6 ca. Vậy **không mô hình nào tự tìm ra tấn công**; phần Recall của cả hai đến từ luật. Lý do chọn Qwen chỉ có thể dựa trên việc nó **không báo giả và không bỏ lửng**, không phải việc nó phát hiện tốt hơn.

**Ba giả thuyết thầy nêu, đối chiếu với số đo:**

1. **Prompt.** Hai mô hình dùng **cùng một prompt** (`build_system_prompt`), nên nội dung prompt không giải thích được khác biệt trong một lần chạy. Nhưng Llama **nhạy với thay đổi prompt và code** hơn Qwen rất nhiều: qua 5 lần chạy, Llama báo giả 329 → 0 → 35 → 35 → 41 ca và UNKNOWN 0 → 146 → … → 119 ca (lần 2 đảo từ báo giả sang UNKNOWN), còn Qwen báo giả 0, 3, 0, 0, 0. Đây là bằng chứng gián tiếp: Llama dao động giữa "báo nhiều" và "không kết luận" khi prompt đổi. Chưa thử viết prompt riêng cho Llama nên chưa biết có sửa được không.
2. **Độ dài log.** Trên ca bình thường: log 1 sự kiện (226 ca) Llama UNKNOWN 21%, không FP; log 2 sự kiện (101 ca) UNKNOWN 43%; log 3–4 sự kiện (123 ca) Llama báo giả 33%. Ca bị báo giả trung bình 3,1 sự kiện / 4.333 ký tự, ca đúng 1,6 sự kiện / 2.338 ký tự. Lý do Llama ghi: "Có nhiều tiến trình mới được tạo trong thời gian ngắn". Qwen 0% ở mọi độ dài. **Hạn chế:** ca dài nhất chỉ 4 sự kiện, nên chưa kiểm được log dài; độ dài lẫn với loại ca (41 FP đều thuộc các nhóm `devops_deploy`, `network_monitoring`, `it_admin_remote_support`, `onedrive_sync_flow` của Bài 2 và `typo_admin_twice` của Bài 3).
3. **Kiểu sự kiện.** Rõ nhất là **PowerShell ScriptBlock (Event 4104): Llama trả UNKNOWN 62/63 ca bình thường có 4104** (Qwen 0/63), chiếm hơn một nửa trong 113 ca bình thường Llama bỏ lửng. Ca có 4624/4625 bị Llama báo giả khoảng 15% (3/20 mỗi loại), Qwen 0%.

**Log máy thật cùng chiều:** Llama trả UNKNOWN 75–90% số lô (Qwen 16–46%), Llama chỉ báo ALERT 0,2–0,6% còn Qwen 18–20% ở DENIA. Vì không có nhãn nên không biết Llama bỏ sót bao nhiêu.

**Tốc độ không nhất quán giữa hai môi trường:** trên máy local, Llama chậm gấp đôi (12,3 so với 6,1 giây/ca); trên Kaggle với log thật, Llama nhanh hơn (4,6–5,7 so với 8–12 giây/lô). Chưa đo lý do (ví dụ độ dài đầu ra), nên không kết luận Qwen nhanh hơn nói chung.

**Chưa kiểm chứng (cần thí nghiệm riêng):** (a) prompt riêng cho Llama, (b) thêm ca log dài hơn 4 sự kiện để tách tác động độ dài, (c) cùng một prompt nhưng bỏ phần gợi ý của luật để tách vai trò của luật, (d) lượng tử hoá và kích thước ngữ cảnh. Vì vậy, kết luận hiện tại chỉ là: **Qwen ổn định hơn và không báo giả trên bộ này; nguyên nhân gốc trong Llama chưa được xác định.**

## 6. Công cụ không dùng AI thật: DeepBlueCLI

Ngoài bản mô phỏng ở trên, DeepBlueCLI **bản thật** đã được chạy trên log EVTX thật (không cùng dữ liệu 600 ca, vì 600 ca là file XML tự sinh):

| Bộ dữ liệu | Kết quả DeepBlueCLI thật |
|---|---|
| EVTX-ATTACK-SAMPLES, 278 file tấn công | bắt 43/278 = **15,5%** (độ nhạy) |
| Log Windows 10 bình thường, 351 file đã quét | 3 báo giả = **0,85%** |

Độ nhạy của DeepBlueCLI thật (15,5%) gần với bản mô phỏng (15,3%), nhưng đây là hai bộ dữ liệu khác nhau nên chỉ là trùng hợp, không chứng minh mô phỏng đúng. File: `eval_real/deepblue_attack_samples_NHL.csv`, `eval_real/deepblue_baseline_normal_NHL.csv`; so sánh trên 23 ca log thật: `eval_real/SO_SANH_CONG_CU.md`.

## 7. Độ trễ

- **Độ trễ đo thật** (từ lúc sinh sự kiện đến khi nhận cảnh báo Telegram), phiên đo ngày 11 đến 12/11 với Qwen: trung vị **23,7 giây** (P95 32,9 giây, tối đa 33,9 giây, 13 cảnh báo đã gửi). AI phân tích chiếm khoảng 58%, client gom và gửi khoảng 31%. Chi tiết: `results/LATENCY_REPORT.md`.
- **Cột "độ trễ toàn trình" trong bảng benchmark chỉ là ước lượng** (thời gian suy luận cộng hằng số 3,68 giây), không phải số đo. Không dùng để so với số đo thật.
- **Thời gian suy luận khi chạy benchmark** (lần 3c, GPU RTX 3050 Laptop, giới hạn tạm dừng khi GPU đạt 80°C): Qwen trung bình 6,1 giây/ca, Llama 12,3 giây/ca. Trong cả lần chạy GPU chỉ chạm 80°C một lần và nguội ngay sau 5 giây. Con số phụ thuộc nhiệt độ và tải máy, nên chỉ dùng để so hai mô hình trong cùng một lần chạy.
- Số đo độ trễ được thực hiện trước khi gộp code, mẫu còn nhỏ (13 cảnh báo, 1 máy client), nên cần đo lại.

## 8. Chống trùng cảnh báo và độ ổn định

- `core/alerting.py` gom cảnh báo theo (máy, mã MITRE cha) trong 10 phút. Trong phiên đo: 13 cảnh báo được gửi, 23 ALERT bị chặn vì trùng. Có test `tests/test_alerting.py`; toàn bộ 27 test đều OK.
- Agent giữ log khi server ngừng và gửi bù khi server chạy lại, không mất log (một lô chờ 378 giây).
- Chưa có phép thử chạy liên tục nhiều giờ, và chưa đo tỉ lệ chặn nhầm của cơ chế chống trùng.

## 8A. Log máy thật (Kaggle và Colab)

Kết quả quét log thật của 3 máy (149.363 sự kiện) đã tách thành file riêng: [log_mat_that.md](log_mat_that.md). Số liệu đó chạy bằng code trước 05/12, chưa chạy lại với luật LOLBin và prompt mới, và chưa có nhãn nên không có Recall.

## 9. Hạn chế

1. **Dữ liệu tự sinh và luật do cùng nhóm viết**, nên kết quả có thể không phản ánh log thật. Cần thêm đánh giá trên log thật (đã có một phần ở phần 6).
2. **Recall phụ thuộc nhiều vào luật và dữ liệu:** Qwen 90,0%, Llama 89,3%, nhưng AI một mình chỉ bắt đúng 1 ca với Qwen; Bài 3 vẫn thấp nhất (Qwen 80,0%). Còn 15 ca tấn công Qwen bỏ sót ở các nhóm ghi tại phần 4.
3. **Chỉnh theo bộ test:** 70 ca dữ liệu được thay và 6 mẫu luật LOLBin được thêm sau khi đã xem kết quả trên chính bộ 600 ca này. Cần một bộ ca mới, chưa từng dùng để chỉnh, để ước lượng độc lập; và cần thí nghiệm riêng để tách tác động của luật với tác động của prompt.
4. **DeepBlueCLI và Sigma ở bảng 600 ca là mô phỏng**, chưa chạy công cụ thật trên cùng dữ liệu; Sigma chưa chạy thật ở bất kỳ bộ nào.
5. **Mỗi cấu hình chạy một lần** (nhiệt độ sinh 0), chưa lặp để đo độ biến thiên.
6. **Chưa đo riêng tác dụng của ReAct trên 600 ca.** (Đã đo bật/tắt trên log thật, xem `eval_real/KET_QUA_BAT_TAT_REACT.md`.) ReAct (`verify_alert`) được bật mặc định (`ENABLE_REACT_AGENT=1`) khi chạy, nhưng `comparison_details.csv` không ghi ca nào đã gọi ReAct, gọi công cụ nào, hay ReAct có hạ cảnh báo không; chưa chạy so sánh bật/tắt ReAct. Do đó không có số lô bị ReAct hạ cảnh báo và chưa biết ReAct đóng góp bao nhiêu vào kết quả. Các số về ReAct chỉ có ở bộ 5 ca local và log máy thật (xem `log_mat_that.md`).

## 10. File dữ liệu trong repo

| File | Nội dung |
|---|---|
| `results/benchmark600/comparison_summary.csv` | Bảng tổng hợp theo bài và toàn bộ |
| `results/benchmark600/comparison_details.csv` | Kết quả từng ca, từng mô hình (nhãn chuẩn, dự đoán, nguồn quyết định, lý do) |
| `results/benchmark600/scenario_{1,2,3}_details.csv` | Chi tiết từng ca theo bài |
| `results/benchmark600_update_old/` | Số liệu lần chạy 1 (code cũ), giữ để đối chiếu |
| `labels/cases_labels.csv` | Nhãn từng ca của các bộ dữ liệu nhỏ |
| `data_benchmark/` | 600 ca (XML) và `manifest.json` nhãn chuẩn |
| `eval_real/*_NHL.csv` | Kết quả DeepBlueCLI thật |
| `core/run_scenario_benchmark.py`, `bat/run_scenarios.bat` | Chạy lại benchmark (có lưu sau từng ca, tiếp tục được khi bị ngắt) |
| `results/benchmark600_before_*_20261205/`, `results/benchmark600_backup_20261205/` | Số liệu các bước trung gian ngày 05/12 (xem phần 5) |
