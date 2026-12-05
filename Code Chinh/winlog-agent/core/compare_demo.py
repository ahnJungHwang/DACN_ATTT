"""
So sánh nhanh phục vụ demo: cùng một mẫu ca (mặc định 6 tấn công + 6 bình thường, rải đều 3 Bài của data_benchmark/)
chạy qua Qwen, Llama, DeepBlueCLI (mô phỏng regex), Sigma (mô phỏng regex) và Rule-only (chỉ luật tương quan).
In bảng Precision / Recall / F1 / báo nhầm / thời gian và GPU đỉnh (chỉ với 2 mô hình AI), lưu results/compare_demo.csv.

LƯU Ý: mẫu nhỏ (mặc định 12 ca) chỉ để minh hoạ khi trình diễn, KHÔNG thay cho số đo đầy đủ 600 ca ở
results/benchmark600/. DeepBlueCLI và Sigma ở đây là luật regex mô phỏng, không phải công cụ gốc.
Ví dụ:  python core/compare_demo.py --per-class 6 --models qwen,llama,deepblue,sigma,rule_only
"""
import argparse
import csv
import random
import shutil
import sys
import time
from pathlib import Path

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from analyze import correlate_security_events, is_benign_noise, read_events  # noqa: E402
from evaluate import BASE, calculate_metrics, pace_model_calls, resolve_case_dir, run_single_evaluation  # noqa: E402
from local_benchmark import GpuSampler  # noqa: E402
from run_scenario_benchmark import SCENARIOS_EXPANDED, get_scenario_cases, print_table, read_ground_truth  # noqa: E402

AI_MODELS = ("qwen", "llama")
ALL_METHODS = ("qwen", "llama", "deepblue", "sigma", "rule_only")
LABELS = {"qwen": "Qwen 2.5 3B", "llama": "Llama 3.2 3B", "deepblue": "DeepBlueCLI (mô phỏng)",
          "sigma": "Sigma (mô phỏng)", "rule_only": "Rule-only (luật tương quan)"}


def pick_cases(data_dir: Path, per_class: int, seed: int) -> list[tuple[str, str]]:
    """Chọn per_class ca tấn công + per_class ca bình thường, chia đều cho 3 Bài. Trả về [(case_id, truth)]."""
    rng = random.Random(seed)
    attack, normal = [], []
    for key in SCENARIOS_EXPANDED:
        ids = get_scenario_cases(key, data_dir)
        truth = {i: read_ground_truth(i, data_dir) for i in ids}
        attack.append([i for i in ids if truth[i] == "ALERT"])
        normal.append([i for i in ids if truth[i] != "ALERT"])
    picked = []
    for pool, label in ((attack, "ALERT"), (normal, "NORMAL")):
        for n in range(per_class):
            bucket = pool[n % len(pool)]  # xoay vòng giữa các Bài
            if bucket:
                picked.append((bucket.pop(rng.randrange(len(bucket))), label))
    return picked


def run_rule_only(case_id: str, data_dir: Path) -> dict:
    """Chỉ lớp luật: ALERT khi có tín hiệu mạnh (strong_stages), ngược lại NORMAL. Không gọi AI."""
    t0 = time.perf_counter()
    raw = read_events(resolve_case_dir(case_id, data_dir))
    events = [e for e in raw if not is_benign_noise(e)] or raw
    findings = correlate_security_events(events)
    return {"pred_label": "ALERT" if findings["strong_stages"] else "NORMAL",
            "elapsed_seconds": round(time.perf_counter() - t0, 4), "json_valid": True, "decision_source": "rule"}


def run_method(method: str, case_id: str, data_dir: Path) -> tuple[dict, dict | None]:
    if method == "rule_only":
        return run_rule_only(case_id, data_dir), None
    if method in AI_MODELS:
        with GpuSampler() as gpu:
            res = run_single_evaluation(case_id, method, data_dir=data_dir)
        g = gpu.summary()
        return res, {"temp": g["gpu_temp_max_c"] or 0, "util": g["gpu_util_mean_pct"] or 0, "vram": g["vram_peak_mib"] or 0}
    return run_single_evaluation(case_id, method, data_dir=data_dir), None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--per-class", type=int, default=6, help="Số ca tấn công và số ca bình thường (mặc định 6 + 6)")
    ap.add_argument("--models", default=",".join(ALL_METHODS))
    ap.add_argument("--data-dir", default="data_benchmark")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-gpu-temp", type=int, default=80, help="Tạm dừng khi GPU >= ngưỡng này; 0 = tắt")
    args = ap.parse_args()

    methods = [m.strip() for m in args.models.split(",") if m.strip() in ALL_METHODS]
    data_dir = BASE / args.data_dir
    cases = pick_cases(data_dir, args.per_class, args.seed)
    if not cases:
        sys.exit(f"[!] Không có ca nào trong {data_dir}. Chạy core/build_600_cases.py trước.")
    if args.max_gpu_temp > 0 and shutil.which("nvidia-smi") and any(m in AI_MODELS for m in methods):
        pace_model_calls(args.max_gpu_temp, resume_gap=10)

    print("=" * 100)
    print(f"  SO SÁNH NHANH: {len(cases)} ca ({sum(t == 'ALERT' for _, t in cases)} tấn công / "
          f"{sum(t != 'ALERT' for _, t in cases)} bình thường) x {', '.join(LABELS[m] for m in methods)}")
    print("=" * 100)

    records = {m: [] for m in methods}
    gpu_peak = {m: {"temp": 0, "util": 0, "vram": 0} for m in methods if m in AI_MODELS}
    rows = []
    for i, (cid, truth) in enumerate(cases, 1):
        line = []
        for m in methods:
            res, gpu = run_method(m, cid, data_dir)
            rec = {"ground_truth": truth, "pred_label": res["pred_label"], "elapsed_seconds": res["elapsed_seconds"],
                   "json_valid": res.get("json_valid", True), "decision_source": res.get("decision_source", "")}
            records[m].append(rec)
            if gpu:
                for k in ("temp", "vram"):
                    gpu_peak[m][k] = max(gpu_peak[m][k], gpu[k])
                gpu_peak[m]["util"] = max(gpu_peak[m]["util"], gpu["util"])  # util = trung bình theo ca, lấy ca cao nhất
            ok = "✓" if (res["pred_label"] == "ALERT") == (truth == "ALERT") and res["pred_label"] in ("ALERT", "NORMAL") else "✗"
            line.append(f"{m}={res['pred_label']}{ok}")
            rows.append({"case_id": cid, "ground_truth": truth, "method": m, "pred_label": res["pred_label"],
                         "elapsed_seconds": res["elapsed_seconds"], "decision_source": res.get("decision_source", "")})
        print(f"[{i:>2}/{len(cases)}] {cid[:46]:<46} thật={truth:<6} | " + "  ".join(line), flush=True)

    summary = {m: calculate_metrics(records[m]) for m in methods}
    print_table(f"BẢNG SO SÁNH TRÊN MẪU {len(cases)} CA (minh hoạ, không thay cho 600 ca)", summary, methods)
    if gpu_peak:
        print("GPU đỉnh khi chạy (chỉ mô hình AI): " + " | ".join(
            f"{m.upper()}: nhiệt độ đỉnh {g['temp']}°C, GPU TB cao nhất {g['util']}%, VRAM đỉnh {g['vram']} MiB" for m, g in gpu_peak.items()))
    print("Ghi chú: DeepBlueCLI và Sigma là luật regex mô phỏng; Rule-only = chỉ luật tương quan, không AI; "
          "mẫu nhỏ nên số chỉ mang tính minh hoạ.")

    out = BASE / "results" / "compare_demo.csv"
    with out.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"[+] Đã lưu kết quả từng ca: {out}")


if __name__ == "__main__":
    main()
