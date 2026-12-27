"""
Thí nghiệm bật / tắt ReAct trên CÙNG dữ liệu, CÙNG mô hình, CÙNG đầu ra vòng 1.

Vòng 1 chỉ chạy một lần cho mỗi lô; bốn cấu hình dưới đây dùng chung kết quả đó, nên khác biệt giữa chúng chỉ do vòng 2:
  rules : chỉ luật mạnh (không AI)
  round1: luật + AI vòng 1, không có vòng 2
  self  : luật + AI vòng 1 + tự thẩm định một lượt (ENABLE_REACT_AGENT=0)
  react : luật + AI vòng 1 + ReAct có công cụ (ENABLE_REACT_AGENT=1)

Bộ ca (dựng bằng build_cases.ps1 / build_normal_cases.ps1):
  main   : eval_real/cases, 66 ca đã công bố (13 scored + 2 coverage + 51 cửa sổ bình thường), nhóm ID mở rộng bật như đợt đo cũ
  holdout: eval_real/cases_holdout, bộ độc lập (labels_holdout.json + evtx-baseline), 12 ID như agent thật

Chạy:     python eval_real/ablation_react.py --set main
Báo cáo:  python eval_real/ablation_react.py --set main --report
Lặp ReAct: python eval_real/ablation_react.py --set main --replay 3   (dùng lại đầu ra vòng 1 đã lưu, chỉ chạy vòng 2)
Chạy lại lệnh cũ sẽ bỏ qua ca đã có trong file kết quả.
"""
import argparse
import copy
import csv
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ARMS = ("rules", "round1", "self", "react")
ARM_NAMES = {"rules": "Chỉ luật (không AI)", "round1": "Luật + AI vòng 1", "self": "Luật + AI + tự thẩm định",
             "react": "Luật + AI + ReAct"}


def metrics(rows: list[dict], arm: str) -> dict:
    """Chỉ ALERT được tính là báo động; UNKNOWN / REVIEW là không báo (bỏ sót ở ca tấn công) và đếm riêng."""
    attack = [r for r in rows if r["ground_truth"] == "ALERT"]
    normal = [r for r in rows if r["ground_truth"] == "NORMAL"]
    tp = sum(r[arm] == "ALERT" for r in attack)
    fp = sum(r[arm] == "ALERT" for r in normal)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / len(attack) if attack else 0.0
    return {"tp": tp, "fn": len(attack) - tp, "fp": fp, "tn": len(normal) - fp, "precision": precision, "recall": recall,
            "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
            "unsure": sum(r[arm] in ("UNKNOWN", "REVIEW") for r in rows)}


def flips(rows: list[dict], before: str, after: str) -> tuple[list[dict], list[dict]]:
    """Ca đổi giữa ALERT và không-ALERT khi thay cấu hình -> (đổi thành đúng, đổi thành sai)."""
    good, bad = [], []
    for r in rows:
        if (r[before] == "ALERT") != (r[after] == "ALERT"):
            (good if (r[after] == "ALERT") == (r["ground_truth"] == "ALERT") else bad).append(r)
    return good, bad


def load_set(name: str) -> tuple[Path, list[dict]]:
    """Ca được chấm điểm. Bộ main lấy đúng danh sách ca của file kết quả đã công bố."""
    folder = HERE / ("cases" if name == "main" else "cases_holdout")
    cases = []
    if name == "main":
        with open(HERE / "combined_results_full_test.csv", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                if r["tool"] == "rules" and r["pred"] != "NOISE_ONLY" and r["category"] in ("scored", "coverage", "normal_full"):
                    cases.append({k: r[k] for k in ("case_id", "category", "ground_truth")})
    else:
        for mf in sorted(folder.glob("*/manifest.json")):
            m = json.loads(mf.read_text(encoding="utf-8-sig"))
            if m["category"] in ("scored", "normal_session"):
                cases.append({k: m[k] for k in ("case_id", "category", "ground_truth")})
    return folder, cases


def wait_for_gpu(pause_at: int = 80, resume_at: int = 70) -> None:
    def temp() -> int:
        out = subprocess.run(["nvidia-smi", "--query-gpu=temperature.gpu", "--format=csv,noheader"],
                             capture_output=True, text=True, check=True).stdout
        return int(out.split()[0])
    if temp() >= pause_at:
        while temp() > resume_at:
            time.sleep(3)


def run(args) -> None:
    if args.set == "main":
        os.environ["ENABLE_EXTENDED_IDS"] = "1"  # như đợt đo 66 ca đã công bố
    sys.path.insert(0, str(ROOT / "core"))
    import analyze as A
    import requests

    real_post = requests.post

    def post(url, json=None, **kw):  # giữ mô hình trong VRAM giữa các lần gọi: chỉ đổi thời gian nạp, không đổi kết quả
        wait_for_gpu()
        return real_post(url, json={**json, "keep_alive": "10m"}, **kw)
    requests.post = post

    sha = {f: hashlib.sha256((ROOT / "core" / f).read_bytes()).hexdigest() for f in ("analyze.py", "react_agent.py")}
    folder, cases = load_set(args.set)
    out = args.out
    done = {}
    if out.exists():
        for line in out.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            if r["sha"] != sha:
                sys.exit(f"{out} được chạy bằng code khác; đổi --out để không trộn hai phiên bản")
            done[r["case_id"]] = r
    model, schema = A.MODELS[args.model], A.BatchVerdict.model_json_schema()
    print(f"{args.set}: {len(cases)} ca, còn {len(cases) - len(done)}", flush=True)
    for c in cases:
        if c["case_id"] in done:
            continue
        raw = A.read_events(folder / c["case_id"])
        events = [e for e in raw if not A.is_benign_noise(e)] or raw
        findings = A.correlate_security_events(events)
        batches = A.split_event_batches(events, max_chars=A.MAX_BATCH_CHARS)
        first, errors, seconds = [], [], {"round1": 0.0, "self": 0.0, "react": 0.0}
        t0 = time.perf_counter()
        for n, batch in enumerate(batches, 1):
            refs = {e["event_ref"] for e in batch}
            hints = "\n".join(f"- {d}" for d in findings["details"] if any(ref in d for ref in refs))
            prompt = A.build_system_prompt(schema, correlation_hints=hints, event_ids={e["event_id"] for e in batch})
            try:
                verdict, _ = A.analyze_batch(batch, model, prompt, schema)
                first.append({"batch": n, "verdict": verdict})
            except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
                errors.append(f"Batch {n}: {type(exc).__name__}: {str(exc)[:200]}")
        seconds["round1"] = time.perf_counter() - t0
        row = {**c, "sha": sha, "model": model, "events": len(events), "batches": len(batches), "errors": errors,
               "rules": "ALERT" if findings["strong_stages"] else "NORMAL", "strong_stages": findings["strong_stages"]}

        def combine(results):
            return A.combine_batch_results(copy.deepcopy(results), len(batches), list(errors), copy.deepcopy(findings))[1]

        row["round1"] = combine(first)["label"]
        row["round1_alerts"] = [{"batch": r["batch"], **{k: r["verdict"][k] for k in ("label", "reason", "evidence_refs", "detected_stages")}}
                                for r in first if r["verdict"]["label"] != "NORMAL"]
        for arm, flag in (("self", "0"), ("react", "1")):
            os.environ["ENABLE_REACT_AGENT"] = flag
            results, second, t0 = copy.deepcopy(first), [], time.perf_counter()
            for item in results:
                so = A.second_opinion_step(item["verdict"], batches[item["batch"] - 1], model, events, findings)
                if so:
                    second.append({"batch": item["batch"], "after": item["verdict"]["label"], **so})
            seconds[arm] = time.perf_counter() - t0
            row[arm], row[f"{arm}_steps"] = combine(results)["label"], second
        row["seconds"] = {k: round(v, 1) for k, v in seconds.items()}
        with open(out, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(f"{c['case_id']:52} GT={c['ground_truth']:6} " + " ".join(f"{a}={row[a]}" for a in ARMS)
              + f" lô={len(batches)} lỗi={len(errors)} {row['seconds']}", flush=True)


def replay(args) -> None:
    """Chạy lại riêng ReAct N lần trên đầu ra vòng 1 đã lưu (lô không ghi trong round1_alerts là NORMAL)."""
    os.environ["ENABLE_REACT_AGENT"] = "1"
    if args.set == "main":
        os.environ["ENABLE_EXTENDED_IDS"] = "1"
    sys.path.insert(0, str(ROOT / "core"))
    import analyze as A

    folder, _ = load_set(args.set)
    sha = hashlib.sha256((ROOT / "core" / "react_agent.py").read_bytes()).hexdigest()
    rows = [json.loads(line) for line in args.out.read_text(encoding="utf-8").splitlines()]
    out = args.out.with_name(args.out.stem + "_replay.jsonl")
    with open(out, "w", encoding="utf-8") as f:
        for n in range(1, args.replay + 1):
            result, failed, total = [], 0, 0
            for r in rows:
                label, steps = r["round1"], []
                if r["round1_alerts"]:
                    raw = A.read_events(folder / r["case_id"])
                    events = [e for e in raw if not A.is_benign_noise(e)] or raw
                    findings = A.correlate_security_events(events)
                    batches = A.split_event_batches(events, max_chars=A.MAX_BATCH_CHARS)
                    saved = {a["batch"]: a for a in r["round1_alerts"]}
                    results = []
                    for i, batch in enumerate(batches, 1):
                        a = saved.get(i, {"label": "NORMAL", "reason": "-", "evidence_refs": [], "detected_stages": []})
                        v = {**{k: copy.deepcopy(a[k]) for k in ("label", "reason", "evidence_refs", "detected_stages")}, "limitations": []}
                        wait_for_gpu()
                        so = A.second_opinion_step(v, batch, A.MODELS[args.model], events, findings)
                        if so:
                            total, failed = total + 1, failed + bool(so["error"])
                            steps.append({"batch": i, "after": v["label"], **so})
                        results.append({"batch": i, "verdict": v})
                    label = A.combine_batch_results(results, len(batches), list(r["errors"]), findings)[1]["label"]
                row = {"run": n, "sha_react": sha, "case_id": r["case_id"], "category": r["category"],
                       "ground_truth": r["ground_truth"], "react": label, "react_steps": steps}
                result.append(row)
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            m = metrics(result, "react")
            print(f"{args.set} lần {n}: TP={m['tp']} FN={m['fn']} FP={m['fp']} P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} "
                  f"ReAct lỗi {failed}/{total}; báo nhầm: {[r['case_id'] for r in result if r['react'] == 'ALERT' != r['ground_truth']]}", flush=True)


def report(args) -> None:
    rows = [json.loads(line) for line in args.out.read_text(encoding="utf-8").splitlines()]
    expected = len(load_set(args.set)[1])
    n_attack = sum(r["ground_truth"] == "ALERT" for r in rows)
    print(f"Số ca: {len(rows)}/{expected} ({n_attack} tấn công, {len(rows) - n_attack} bình thường); mô hình {rows[0]['model']}\n")
    print("| Cấu hình | TP | FN | FP | TN | Precision | Recall | F1 | UNKNOWN / REVIEW |")
    print("|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|")
    for arm in ARMS:
        m = metrics(rows, arm)
        print(f"| {ARM_NAMES[arm]} | {m['tp']} | {m['fn']} | {m['fp']} | {m['tn']} | {m['precision']:.1%} | {m['recall']:.1%} "
              f"| {m['f1']:.3f} | {m['unsure']} |")
    print("\n| So sánh | Đổi thành đúng | Đổi thành sai |\n|---|---|---|")
    for a, b in (("rules", "round1"), ("round1", "self"), ("round1", "react"), ("self", "react"), ("rules", "react")):
        good, bad = flips(rows, a, b)
        print(f"| {ARM_NAMES[a]} → {ARM_NAMES[b]} | {len(good)}: {', '.join(r['case_id'] for r in good) or '-'} "
              f"| {len(bad)}: {', '.join(r['case_id'] for r in bad) or '-'} |")
    batches = sum(r["batches"] for r in rows)
    print(f"\nLô: {batches}; lô lỗi vòng 1: {sum(len(r['errors']) for r in rows)}; "
          + "; ".join(f"{k}: {sum(r['seconds'][k] for r in rows):.0f} s" for k in ("round1", "self", "react")))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--set", choices=("main", "holdout"), default="main")
    parser.add_argument("--model", choices=("qwen", "llama"), default="qwen")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--report", action="store_true")
    parser.add_argument("--replay", type=int, metavar="N")
    options = parser.parse_args()
    options.out = options.out or HERE / f"ablation_{options.set}_{options.model}.jsonl"
    (report if options.report else replay if options.replay else run)(options)
