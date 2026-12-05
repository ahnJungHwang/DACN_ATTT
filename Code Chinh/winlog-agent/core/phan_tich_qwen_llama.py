"""Phân tích vì sao Qwen hơn Llama trên 600 ca, chỉ từ số đo của nhóm (results/benchmark600/comparison_details.csv + data_benchmark/).
Chạy: python core/phan_tich_qwen_llama.py   (không gọi mô hình, chạy vài giây)."""
from pathlib import Path
import csv, collections, re, sys, statistics as st
sys.stdout.reconfigure(encoding="utf-8")
B = str(Path(__file__).resolve().parent.parent)  # thư mục gốc winlog-agent
sys.path.insert(0, B + "/core")
from analyze import resolve_case_dir

D = Path(B) / "data_benchmark"
r = list(csv.DictReader(open(B + "/results/benchmark600/comparison_details.csv", encoding="utf-8-sig")))
q = {x['case_id']: x for x in r if x['model_key'] == 'qwen'}
l = {x['case_id']: x for x in r if x['model_key'] == 'llama'}

def feats(cid):
    d = resolve_case_dir(cid, D)
    s = (d / "security.xml").read_text(encoding="utf-8", errors="ignore") if (d / "security.xml").is_file() else ""
    p = (d / "powershell.xml").read_text(encoding="utf-8", errors="ignore") if (d / "powershell.xml").is_file() else ""
    ids = re.findall(r"<EventID>(\d+)</EventID>", s + p)
    return {"n": len(ids), "chars": len(s) + len(p), "ids": set(ids), "has_ps": bool(p.strip())}
F = {c: feats(c) for c in q}

def cat(x):
    return x['ground_truth'] + "/" + x['pred_label']

print("== 1. Loại lỗi Llama theo Bài (ca bình thường)")
for sc in sorted({x['scenario'] for x in l.values()}):
    n = [x for x in l.values() if x['scenario'] == sc and x['ground_truth'] == 'NORMAL']
    c = collections.Counter(x['pred_label'] for x in n)
    cq = collections.Counter(q[x['case_id']]['pred_label'] for x in n)
    print(sc, "Llama", dict(c), "| Qwen", dict(cq))

print("\n== 2. Độ dài log (số sự kiện) và nhãn trên 450 ca bình thường")
bins = [(1, 1), (2, 2), (3, 4), (5, 8), (9, 999)]
for lo, hi in bins:
    ids = [c for c in q if q[c]['ground_truth'] == 'NORMAL' and lo <= F[c]['n'] <= hi]
    if not ids: continue
    def rate(m, lab): return sum(m[c]['pred_label'] == lab for c in ids) / len(ids) * 100
    print(f"{lo}-{hi} sự kiện: {len(ids):>3} ca | Llama UNKNOWN {rate(l,'UNKNOWN'):.0f}% ALERT(FP) {rate(l,'ALERT'):.0f}% | Qwen UNKNOWN {rate(q,'UNKNOWN'):.0f}% ALERT(FP) {rate(q,'ALERT'):.0f}%")
print("số sự kiện TB: UNKNOWN", round(st.mean(F[c]['n'] for c in l if l[c]['pred_label'] == 'UNKNOWN'), 1),
      "| NORMAL đúng", round(st.mean(F[c]['n'] for c in l if l[c]['ground_truth'] == 'NORMAL' and l[c]['pred_label'] == 'NORMAL'), 1),
      "| FP", round(st.mean(F[c]['n'] for c in l if l[c]['pred_label'] == 'ALERT' and l[c]['ground_truth'] == 'NORMAL'), 1))
print("ký tự TB: UNKNOWN", round(st.mean(F[c]['chars'] for c in l if l[c]['pred_label'] == 'UNKNOWN')),
      "| NORMAL đúng", round(st.mean(F[c]['chars'] for c in l if l[c]['ground_truth'] == 'NORMAL' and l[c]['pred_label'] == 'NORMAL')),
      "| FP", round(st.mean(F[c]['chars'] for c in l if l[c]['pred_label'] == 'ALERT' and l[c]['ground_truth'] == 'NORMAL')))

print("\n== 3. Loại sự kiện (có/không EventID) -> tỉ lệ Llama UNKNOWN / FP trên ca bình thường")
norm = [c for c in q if q[c]['ground_truth'] == 'NORMAL']
allids = collections.Counter(i for c in norm for i in F[c]['ids'])
for i, cnt in allids.most_common(8):
    has = [c for c in norm if i in F[c]['ids']]
    f = lambda m, lab: sum(m[c]['pred_label'] == lab for c in has) / len(has) * 100
    print(f"EventID {i}: {len(has)} ca | Llama UNK {f(l,'UNKNOWN'):.0f}% FP {f(l,'ALERT'):.0f}% | Qwen UNK {f(q,'UNKNOWN'):.0f}% FP {f(q,'ALERT'):.0f}%")
for flag, name in ((True, "có PowerShell 4104"), (False, "chỉ Security")):
    has = [c for c in norm if F[c]['has_ps'] == flag]
    if has:
        f = lambda m, lab: sum(m[c]['pred_label'] == lab for c in has) / len(has) * 100
        print(f"{name}: {len(has)} ca | Llama UNK {f(l,'UNKNOWN'):.0f}% FP {f(l,'ALERT'):.0f}% | Qwen UNK {f(q,'UNKNOWN'):.0f}% FP {f(q,'ALERT'):.0f}%")

print("\n== 4. Lý do Llama UNKNOWN / FP (mẫu)")
cu = collections.Counter(re.sub(r"\s+", " ", x['reason'])[:80] for x in l.values() if x['pred_label'] == 'UNKNOWN')
for k, v in cu.most_common(5): print(v, k)
print("-- FP")
cf = collections.Counter(re.sub(r"\s+", " ", x['reason'])[:90] for x in l.values() if x['pred_label'] == 'ALERT' and x['ground_truth'] == 'NORMAL')
for k, v in cf.most_common(5): print(v, k)

print("\n== 5. Tên ca hay bị Llama FP")
print(sorted((c, F[c]['n']) for c in l if l[c]['pred_label'] == 'ALERT' and l[c]['ground_truth'] == 'NORMAL')[:41])

print("\n== 6. Ca tấn công không bị luật cứng bắt (AI một mình quyết định)")
att = [c for c in q if q[c]['ground_truth'] == 'ALERT']
for m, nm in ((q, 'Qwen'), (l, 'Llama')):
    ai_only = [c for c in att if m[c]['decision_source'] == 'ai']
    print(nm, "ca tấn công do AI quyết:", len(ai_only), "-> nhãn:", dict(collections.Counter(m[c]['pred_label'] for c in ai_only)))
print("Thời gian/ca: Qwen", round(st.mean(float(x['elapsed_seconds']) for x in q.values()), 2), "Llama", round(st.mean(float(x['elapsed_seconds']) for x in l.values()), 2))
print("Qwen/Llama khác nhãn:", sum(q[c]['pred_label'] != l[c]['pred_label'] for c in q), "ca")
