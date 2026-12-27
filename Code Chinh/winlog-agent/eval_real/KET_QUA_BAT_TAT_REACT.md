# Thí nghiệm bật và tắt ReAct trên cùng dữ liệu

Ngày 27/12/2026. Mô hình Qwen 2.5 3B (Q4_K_M), Ollama 0.40.26, GPU RTX 3050 Laptop 4 GB, nhiệt độ sinh 0.

## Kết luận ngắn

1. **ReAct giảm báo nhầm của AI.** Trên 66 ca log thật, AI vòng 1 báo nhầm 7/51 cửa sổ bình thường; sau khi sửa lỗi cắt JSON, ReAct đưa xuống 1–2/51 (3 lần chạy).
2. **Đổi lại, ReAct gỡ mất ca tấn công duy nhất mà AI bắt thêm** (`dbc_psattack`, cả 4 lần chạy).
3. **Chỉ dùng luật vẫn có F1 cao nhất trên 66 ca** (0,800 so với 0,741–0,769). AI và ReAct chưa cải thiện khả năng phát hiện.
4. **Không có ca nào ReAct kết luận đúng mà cả luật lẫn vòng 1 đều sai.**
5. **Trên dữ liệu ngoài, luật của nhóm yếu đi nhiều:** F1 0,357, so với 0,944 trên bộ 600 ca tự sinh.

Đóng góp đo được của ReAct là lọc bớt báo nhầm do chính AI tạo ra. Việc giải thích cảnh báo bằng tiếng Việt có trong sản phẩm nhưng chưa được đo chất lượng.

## 1. Cách đo

- Vòng 1 chỉ chạy một lần mỗi lô. Mọi cấu hình dùng chung đầu ra đó, nên khác biệt chỉ đến từ vòng 2.
- Chỉ ALERT tính là báo động. UNKNOWN và REVIEW ở ca tấn công tính là bỏ sót.
- Script: `ablation_react.py`. Dữ liệu từng ca kèm vết gọi công cụ: `ablation_*_qwen.jsonl` và `ablation_*_qwen_replay.jsonl`.

| Bộ | Tấn công | Bình thường | Nguồn |
| :--- | :---: | :---: | :--- |
| 66 ca (đã công bố) | 13 scored + 2 coverage = **15** | 51 | DeepBlueCLI, EVTX-to-MITRE-Attack; laptop thật 22–24/11 |
| Bộ ngoài (mới) | 19 | 65 | EVTX-ATTACK-SAMPLES; Windows 10 sạch của NextronSystems/evtx-baseline |

Recall và F1 của bộ 66 ca tính trên **15 ca** tấn công, không phải 13.

Nhãn bộ ngoài được chốt trước khi chạy, theo quy tắc cơ học trong `labels_holdout.json`: ca còn sự kiện khác 4624, 1102, 104 thì chấm điểm; 24 ca còn lại không đủ dấu vết trong 12 loại sự kiện agent thu nên không chấm.

## 2. Kết quả trên 66 ca

| Cấu hình | TP | FN | FP | Precision | Recall | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Chỉ luật | 10 | 5 | 0 | 100% | 66,7% | **0,800** |
| Luật + AI vòng 1 | 11 | 4 | 7 | 61,1% | 73,3% | 0,667 |
| Luật + AI + tự thẩm định (tắt ReAct) | 11 | 4 | 7 | 61,1% | 73,3% | 0,667 |
| Luật + AI + ReAct, trước khi sửa | 10 | 5 | 5 | 66,7% | 66,7% | 0,667 |
| Luật + AI + ReAct, sau khi sửa, lần 1 | 10 | 5 | 1 | 90,9% | 66,7% | 0,769 |
| Luật + AI + ReAct, sau khi sửa, lần 2 và 3 | 10 | 5 | 2 | 83,3% | 66,7% | 0,741 |

Bật ReAct (sau khi sửa) so với tắt: 5–6 ca đổi thành đúng, 1 ca đổi thành sai.

## 3. Kết quả trên bộ ngoài

| Cấu hình | TP | FN | FP | Precision | Recall | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Chỉ luật | 5 | 14 | 4 | 55,6% | 26,3% | 0,357 |
| Luật + AI vòng 1 (tự thẩm định cho kết quả giống hệt) | 6 | 13 | 5 | 54,5% | 31,6% | 0,400 |
| Luật + AI + ReAct, trước khi sửa | 5 | 14 | 4 | 55,6% | 26,3% | 0,357 |
| Luật + AI + ReAct, sau khi sửa, lần 1 | 6 | 13 | 4 | 60,0% | 31,6% | 0,414 |
| Luật + AI + ReAct, sau khi sửa, lần 2 và 3 | 5 | 14 | 4 | 55,6% | 26,3% | 0,357 |

Ở lần 1, ca bắt thêm (`eas_de_fake_computeraccount_4720`) được giữ lại vì ReAct bị lỗi JSON, không phải nhờ ReAct kết luận đúng.

**Bộ này không độc lập hoàn toàn.** 11/19 ca tấn công lấy từ file từng được cắt đoạn để sinh bộ `data100`. Trên 8 ca chưa từng dùng: chỉ luật bắt 4/8, thêm AI vòng 1 bắt 5/8, thêm ReAct còn 4/8 (trước khi sửa).

## 4. Phân tích từng ca AI báo nhầm (66 ca)

| Ca | AI đọc sai điều gì | ReAct sau khi sửa (3 lần) |
| :--- | :--- | :--- |
| `lam_full_20261122_1410` | 4797 (kiểm tra tài khoản có mật khẩu trống) bị coi là dò mật khẩu | Gỡ đúng 3/3 |
| `lam_full_20261122_1940` | Như trên, gắn nhãn "Password Dumping" | Gỡ đúng 3/3 |
| `lam_full_20261124_1920` | Như trên | **Giữ sai 3/3** |
| `lam_full_20261122_2050` | Hai sự kiện 5382 (đọc Windows Vault) bị coi là đánh cắp thông tin xác thực | Gỡ đúng 3/3 |
| `lam_full_20261123_1110` | ScriptBlock kèm liệt kê nhóm, AI cho là mở từ `wpsupdate.exe` | Gỡ đúng 1/3; hai lần kia lỗi JSON |
| `lam_full_20261123_1830` | Như trên, có biến tên `$EncodedCommand` | Gỡ đúng 3/3 |
| `lam_full_20261123_1900` | Mở PowerShell và đăng nhập bằng thông tin xác thực tường minh | Gỡ đúng 3/3 |

Bốn trong bảy ca xuất phát từ 4797 và 5382. Hai loại này thuộc nhóm mở rộng, chỉ bật trong thí nghiệm 66 ca; hệ thống thật mặc định tắt.

**Ca ReAct gỡ sai, `dbc_psattack`:** mô hình gọi `get_process_tree('powershell.exe')` hai lần rồi tra đăng nhập, không thấy đăng nhập nào nên kết luận bình thường. Nó coi việc thiếu bằng chứng ở công cụ là bằng chứng vô hại.

**Năm ca luật và ReAct cùng bỏ sót:** `dbc_metasploit_psexec_native`, `dbc_password_spray`, `dbc_psattack`, `e2m_openssh_install`, `e2m_openssh_activation`. Ngoài `dbc_psattack`, vòng 1 trả NORMAL nên ReAct không được gọi. ReAct chỉ xem lại ALERT và UNKNOWN, nên không thể cứu các ca này.

## 5. Lỗi đã sửa trong lúc đo

5/25 cuộc điều tra ReAct hỏng: mô hình viết phần `thought` không dừng, chạm giới hạn 512 token, JSON bị cắt. Hệ thống khi đó quay về tự thẩm định và giữ cảnh báo, tạo ra 4 trong 5 báo nhầm còn lại. Cách sửa: giới hạn `thought` và `final_reason` ở 600 ký tự, nới trần lên 1.024 token. Sau khi sửa còn 5/75 cuộc điều tra lỗi (6,7%).

## 6. Giới hạn

- Lỗi JSON được phát hiện và sửa **sau khi** xem kết quả trên chính hai bộ này. Dòng "sau khi sửa" vì vậy có thể lạc quan.
- Số ca tấn công ít (15 và 19). Chênh 1 ca không đủ để kết luận cấu hình nào tốt hơn.
- Kết quả không lặp lại tuyệt đối dù nhiệt độ sinh bằng 0. Vòng 1 mới chạy một lần, chỉ ReAct được lặp 3 lần.
- Lần đo 24/11 ghi 10/51 báo nhầm và F1 0,611 cho Qwen. Lần này không so trực tiếp được vì khác phiên bản code và khác GPU.
- Nhãn bộ ngoài gán theo quy tắc, chưa có người kiểm chéo.
- ReAct tốn khoảng 14 giây mỗi lô được điều tra trên GPU 4 GB.

## 7. Chạy lại

```powershell
powershell -ExecutionPolicy Bypass -File eval_real\build_cases.ps1 -IdSet Full
powershell -ExecutionPolicy Bypass -File eval_real\build_normal_cases.ps1 -EvtxDir <thư mục log laptop> -Prefix lam_full -IdSet Full
python eval_real\ablation_react.py --set main              # khoảng 35 phút
python eval_real\ablation_react.py --set main --report
python eval_real\ablation_react.py --set main --replay 3
```

Bộ ngoài: `build_cases.ps1` với `-LabelsPath eval_real\labels_holdout.json -OutDir eval_real\cases_holdout`, `build_normal_cases.ps1` trên evtx-baseline với `-Prefix base_normal` và cùng `-OutDir`, rồi đổi thành `--set holdout`.
