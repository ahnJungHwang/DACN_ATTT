"""Test phần tính số của thí nghiệm bật / tắt ReAct (eval_real/ablation_react.py). Không gọi Ollama."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval_real"))
from ablation_react import flips, metrics  # noqa: E402

ROWS = [
    {"case_id": "a", "ground_truth": "ALERT", "round1": "ALERT", "react": "NORMAL"},
    {"case_id": "b", "ground_truth": "ALERT", "round1": "UNKNOWN", "react": "ALERT"},
    {"case_id": "c", "ground_truth": "NORMAL", "round1": "ALERT", "react": "NORMAL"},
    {"case_id": "d", "ground_truth": "NORMAL", "round1": "UNKNOWN", "react": "NORMAL"},
]


class AblationTests(unittest.TestCase):
    def test_unknown_is_a_miss_on_attacks_and_not_a_false_alarm_on_normal(self):
        m = metrics(ROWS, "round1")
        self.assertEqual((1, 1, 1, 1, 2), (m["tp"], m["fn"], m["fp"], m["tn"], m["unsure"]))
        self.assertEqual((0.5, 0.5, 0.5), (m["precision"], m["recall"], m["f1"]))

    def test_no_alert_gives_zero_not_error(self):
        self.assertEqual(0.0, metrics([{"ground_truth": "NORMAL", "x": "NORMAL"}], "x")["f1"])

    def test_flips_split_by_ground_truth(self):
        good, bad = flips(ROWS, "round1", "react")
        self.assertEqual((["b", "c"], ["a"]), ([r["case_id"] for r in good], [r["case_id"] for r in bad]))


if __name__ == "__main__":
    unittest.main()
