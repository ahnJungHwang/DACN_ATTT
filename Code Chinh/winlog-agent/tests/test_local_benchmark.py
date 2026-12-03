"""
Test core/local_benchmark.py: số đo GPU phải là số đo thật (không gán cứng), bộ đo chạy đúng đường của hệ thống
(không dựa vào tên ca để bật ReAct). Không gọi Ollama / nvidia-smi thật.
"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "core"))

import local_benchmark as LB  # noqa: E402


class GpuSamplerTests(unittest.TestCase):
    def test_reports_peak_and_mean_of_real_samples(self):
        samples = iter([{"vram_used_mib": 900, "gpu_util_pct": 10, "gpu_temp_c": 50},
                        {"vram_used_mib": 2600, "gpu_util_pct": 90, "gpu_temp_c": 66},
                        {"vram_used_mib": 2500, "gpu_util_pct": 80, "gpu_temp_c": 64}])
        s = LB.GpuSampler(read=lambda: next(samples, None))
        for _ in range(4):
            s.sample_once()
        self.assertEqual({"vram_idle_mib": 900, "vram_peak_mib": 2600, "gpu_util_mean_pct": 60.0, "gpu_temp_max_c": 66,
                          "samples": 3}, s.summary())

    def test_no_gpu_reading_gives_empty_values_not_made_up_ones(self):
        s = LB.GpuSampler(read=lambda: None)
        s.sample_once()
        self.assertEqual({"vram_idle_mib": "", "vram_peak_mib": "", "gpu_util_mean_pct": "", "gpu_temp_max_c": "",
                          "samples": 0}, s.summary())

    def test_ollama_ps_processor_split(self):
        text = ("NAME                          ID              SIZE      PROCESSOR          UNTIL\n"
                "llama3.2:3b-instruct-q4_K_M   a80c4f17acd5    3.1 GB    35%/65% CPU/GPU    4 minutes from now\n")
        self.assertEqual("35%/65% CPU/GPU", LB.parse_ollama_processor(text, "llama3.2:3b-instruct-q4_K_M"))
        self.assertEqual("", LB.parse_ollama_processor(text, "qwen2.5:3b-instruct-q4_K_M"))


class GpuReadTests(unittest.TestCase):
    def test_parses_decimal_temperature(self):
        """nvidia-smi trên RTX 4050 trả nhiệt độ dạng 43.98 -> trước 03/12 int() hỏng và bộ đo chạy KHÔNG canh nhiệt."""
        self.assertEqual({"vram_used_mib": 0, "gpu_util_pct": 0, "gpu_temp_c": 43.98}, LB.parse_gpu_line("0, 0, 43.98"))

    def test_unreadable_gpu_stops_the_run(self):
        with mock.patch.object(LB, "read_gpu", lambda: None), mock.patch.dict(os.environ, {"BENCH_ALLOW_NO_GPU": ""}):
            with self.assertRaises(SystemExit):
                LB.wait_gpu_cool()
        p = LB.Pacer(read=lambda: None, sleep=lambda s: None)
        with self.assertRaises(SystemExit):
            p.wait()


class PacerTests(unittest.TestCase):
    def test_waits_before_each_call_and_aborts_when_too_hot(self):
        temps = iter([60, 50, 52, 80])
        p = LB.Pacer(read=lambda: {"gpu_temp_c": next(temps)}, sleep=lambda s: None, wait_c=55, abort_c=78)
        f = p.wrap(lambda x: x * 2)
        self.assertEqual(4, f(2))      # 60 -> chờ -> 50 -> gọi
        self.assertEqual(6, f(3))      # 52 -> gọi luôn
        with self.assertRaises(SystemExit):
            f(4)                       # 80 >= 78 -> dừng
        self.assertEqual(1, p.waits)

    def test_pacing_wait_is_not_counted_as_model_time(self):
        clock = [0.0]
        p = LB.Pacer(read=lambda: {"gpu_temp_c": 50}, sleep=lambda s: None)
        p.waited = 0.0
        verdict = {"label": "NORMAL", "detected_stages": [], "evidence_refs": [], "reason": "ok", "limitations": []}

        def slow_batch(*a, **k):
            p.waited += 30.0   # giả lập 30 s chờ nguội trong lần gọi
            clock[0] += 32.0   # tổng 32 s -> mô hình thật chỉ 2 s
            return verdict, {}

        with mock.patch.object(LB.A, "analyze_batch", slow_batch), mock.patch.object(LB, "PACER", p), \
                mock.patch.object(LB.time, "perf_counter", lambda: clock[0]):
            row = LB.run_case(RunCaseTests.CASE, "qwen", sampler_factory=lambda: LB.GpuSampler(read=lambda: None),
                              probe_ask=lambda m: "")
        self.assertEqual(2.0, row["pass1_seconds"])
        self.assertEqual(30.0, row["pacing_wait_seconds"])


class RunCaseTests(unittest.TestCase):
    CASE = {"case_id": "local_case_2_hard_negative_vscode_b64", "title": "t", "ground_truth": "NORMAL",
            "events": [{"event_id": 4688, "event_ref": "E1", "time": "2026-11-29T08:00:00Z",
                        "data": {"NewProcessName": r"C:\Users\Public\x.exe", "CommandLine": "x.exe"}}]}

    def test_react_is_triggered_by_verdict_not_by_case_name(self):
        verify = mock.Mock(return_value=(False, "x"))
        normal = ({"label": "NORMAL", "detected_stages": [], "evidence_refs": [], "reason": "ok", "limitations": []}, {})
        with mock.patch.object(LB.A, "analyze_batch", return_value=normal), mock.patch.object(LB.A, "verify_alert", verify), \
                mock.patch.dict(os.environ, {"ENABLE_REACT_AGENT": "1"}):
            row = LB.run_case(self.CASE, "qwen", sampler_factory=lambda: LB.GpuSampler(read=lambda: None), probe_ask=lambda m: "")
        verify.assert_not_called()  # tên ca có "hard_negative" nhưng vòng 1 ra NORMAL -> không điều tra
        self.assertEqual("NORMAL", row["pred_label"])
        self.assertEqual("", row["vram_peak_mib"])

    def test_alert_pass_one_runs_second_opinion_and_records_cold_load(self):
        verify = mock.Mock(return_value=(True, "ReAct: xác nhận"))
        alert = ({"label": "ALERT", "detected_stages": ["Malware"], "evidence_refs": ["E1"], "reason": "x",
                  "limitations": []}, {"load_duration_ns": 2_500_000_000})
        with mock.patch.object(LB.A, "analyze_batch", return_value=alert), mock.patch.object(LB.A, "verify_alert", verify), \
                mock.patch.object(LB, "unload_models", lambda: None), mock.patch.dict(os.environ, {"ENABLE_REACT_AGENT": "1"}):
            row = LB.run_case(self.CASE, "qwen", sampler_factory=lambda: LB.GpuSampler(read=lambda: None), probe_ask=lambda m: "")
        verify.assert_called_once()
        self.assertEqual("ALERT", row["pred_label"])
        self.assertEqual(2.5, row["pass1_load_seconds"])  # tách thời gian nạp mô hình khỏi thời gian suy luận

    def test_rows_are_written_as_soon_as_measured(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = Path(d, "m.csv")
            w = LB.CsvAppender(out)
            w.add({"a": 1, "b": 2})
            self.assertEqual(["a,b", "1,2"], out.read_text(encoding="utf-8-sig").splitlines())
            w.add({"a": 3, "b": 4})
            self.assertEqual(3, len(out.read_text(encoding="utf-8-sig").splitlines()))


if __name__ == "__main__":
    unittest.main()
