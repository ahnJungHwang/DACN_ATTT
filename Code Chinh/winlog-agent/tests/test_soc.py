"""Kiểm thử phần dashboard: lưu SQLite (siem.py) và hàng đợi cảnh báo SOC + SOAR (soc.py). Không cần server, không gọi Ollama."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "web" / "backend"))

from fastapi import FastAPI, HTTPException  # noqa: E402

import siem  # noqa: E402
import soc  # noqa: E402

RAW = {"time": "2026-12-11T01:00:00Z", "host": "H1", "channel": "Security", "record_id": "7", "event_id": 4625,
       "data": {"IpAddress": "10.0.0.5", "TargetUserName": "victim"}}
ALERT = {"label": "ALERT", "reason": "brute force", "detected_stages": ["T1110 Brute Force", "T1136 Tao tai khoan"],
         "decision_source": "rule+ai"}


class SocBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        db = Path(self.tmp.name) / "t.db"
        siem.DB_PATH = soc.DB_PATH = db
        siem._db = None
        soc._db = None
        self._reset_memory()
        siem._db_init()
        app = FastAPI()
        soc.install(app)
        self.routes = {(r.path, next(iter(r.methods))): r.endpoint for r in app.routes}

    def tearDown(self):
        for c in (siem._db, soc._db):
            if c:
                c.close()
        siem._db = soc._db = None
        self._reset_memory()
        self.tmp.cleanup()

    @staticmethod
    def _reset_memory():
        siem._events.clear(); siem._analyses.clear(); siem._seen_keys.clear(); siem._agents.clear()
        siem._totals.update(events=0, alerts=0, analyses=0)

    def call(self, path, method="GET", *a, **kw):
        return self.routes[(path, method)](*a, **kw)


class SqlitePersistenceTests(SocBase):
    def test_restart_restores_events_analyses_and_counters(self):
        siem._store_events([RAW], "agentA", True, "2026-12-11T01:00:01Z")
        siem.record_verdict("agentA", "H1", ALERT, live=True)
        self._reset_memory()                     # giả lập khởi động lại
        siem._db_restore()
        self.assertEqual(1, len(siem._events))
        self.assertFalse(siem._events[0]["live"])  # nạp lại = lịch sử
        self.assertEqual(1, len(siem._analyses))
        self.assertEqual({"events": 1, "analyses": 1, "alerts": 1}, siem._totals)
        self.assertIn("agentA", siem._agents)

    def test_restore_twice_does_not_duplicate(self):
        siem._store_events([RAW], "agentA", True, "2026-12-11T01:00:01Z")
        self._reset_memory()
        siem._db_restore()
        siem._db_restore()
        self.assertEqual(1, len(siem._events))
        # sự kiện đã khôi phục không được ghi/đếm lại khi client gửi trùng
        self.assertEqual(0, len(siem._store_events([RAW], "agentA", True, "x")))

    def test_system_log_saved_to_db(self):
        sys_xml = ("<Events><Event><System><Provider Name='Service Control Manager'/><EventID>7045</EventID>"
                   "<TimeCreated SystemTime='2026-12-13T01:00:00Z'/><EventRecordID>99</EventRecordID>"
                   "<Channel>System</Channel><Computer>H1</Computer></System><EventData>"
                   "<Data Name='ServiceName'>evilsvc</Data><Data Name='ImagePath'>C:\\x.exe</Data></EventData></Event></Events>")
        siem.record_events("agentA", "H1", "", "", sys_xml)
        rows = siem._db.execute("SELECT json_extract(data,'$.event_id'), json_extract(data,'$.channel') FROM events").fetchall()
        self.assertEqual([(7045, "System")], rows)

    def test_history_not_written_to_db(self):
        siem._store_events([RAW], "case1", False, "2026-12-11T01:00:01Z")
        self.assertEqual(0, siem._db.execute("SELECT COUNT(*) FROM events").fetchone()[0])


class SocQueueTests(SocBase):
    def _alert(self, stages):
        v = dict(ALERT, detected_stages=stages)
        siem._store_events([RAW], "agentA", True, "2026-12-11T01:00:01Z")
        siem.record_verdict("agentA", "H1", v, live=True)
        return self.call("/api/alerts", "GET", "", "", "", 50)[0]

    def test_alert_enters_queue_with_severity_by_stage_count(self):
        a = self._alert(["T1110 a", "T1136 b", "T1098 c"])
        self.assertEqual("Critical", a["severity"])
        self.assertEqual("New", a["status"])
        self.assertEqual("10.0.0.5", a["src_ip"])
        self.assertEqual("T1098, T1110, T1136", a["mitre"])

    def test_alert_attaches_cited_evidence_else_recent(self):
        raws = [dict(RAW, record_id=str(i), time=f"2026-12-11T01:00:0{i}Z") for i in range(1, 8)]
        siem._store_events(raws, "agentA", True, "2026-12-11T01:00:09Z")
        siem.record_verdict("agentA", "H1", ALERT, live=True, ts="t1",
                            evidence_ids=["agentA|2|2026-12-11T01:00:02Z|4625", "agentA|9|khong-co|4625"])
        evs = self.call("/api/alerts/{alert_id}", "GET", "agentA|t1")["raw_log"]["events"]
        self.assertEqual(["2"], [e["id"].split("|")[1] for e in evs])  # đúng sự kiện được trích dẫn
        siem.record_verdict("agentA", "H1", ALERT, live=True, ts="t2")  # không có bằng chứng ghép được
        evs = self.call("/api/alerts/{alert_id}", "GET", "agentA|t2")["raw_log"]["events"]
        self.assertEqual(["3", "4", "5", "6", "7"], [e["id"].split("|")[1] for e in evs])

    def test_normal_verdict_not_queued(self):
        siem.record_verdict("agentA", "H1", {"label": "NORMAL", "reason": "ok"}, live=True)
        self.assertEqual([], self.call("/api/alerts", "GET", "", "", "", 50))

    def test_search_and_filter(self):
        a = self._alert(["T1110 a", "T1136 b"])
        self.assertEqual(1, len(self.call("/api/alerts", "GET", "", "", "T1110", 50)))
        self.assertEqual(1, len(self.call("/api/alerts", "GET", "", "", "10.0.0.5", 50)))
        self.assertEqual(0, len(self.call("/api/alerts", "GET", "Low", "", "", 50)))
        self.assertEqual(a["id"], self.call("/api/alerts/{alert_id}", "GET", a["id"])["id"])

    def test_actions_update_status_and_mttr(self):
        a = self._alert(["T1110 a"])
        body = soc.ActionBody
        self.assertEqual("Investigating", self.call("/api/alerts/{alert_id}/action", "POST", a["id"], body(action="assign"))["status"])
        self.assertEqual(0, self.call("/api/stats", "GET")["mttr_minutes"])  # chưa đóng
        r = self.call("/api/alerts/{alert_id}/action", "POST", a["id"], body(action="false_positive"))
        self.assertEqual("False Positive", r["status"])
        self.assertEqual(2, len(r["actions"]))
        self.assertEqual(1, self.call("/api/stats", "GET")["alerts_24h"])
        self.assertEqual("False Positive", self.call("/api/alerts/{alert_id}", "GET", a["id"])["status"])

    def test_action_errors(self):
        a = self._alert(["T1110 a"])
        with self.assertRaises(HTTPException) as e:
            self.call("/api/alerts/{alert_id}/action", "POST", a["id"], soc.ActionBody(action="nuke"))
        self.assertEqual(400, e.exception.status_code)
        with self.assertRaises(HTTPException) as e:
            self.call("/api/alerts/{alert_id}/action", "POST", "khong-co", soc.ActionBody(action="assign"))
        self.assertEqual(404, e.exception.status_code)


class SoarEnforceTests(unittest.TestCase):
    def test_default_is_dry_run_and_runs_nothing(self):
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch("soc.subprocess.run") as run:
            os.environ.pop("SOAR_ENFORCE", None)
            msg = soc._enforce("block_ip", "203.0.113.9")
            run.assert_not_called()
        self.assertIn("DRY-RUN", msg)
        self.assertIn("remoteip=203.0.113.9", msg)

    @unittest.skipUnless(sys.platform == "win32", "netsh chỉ có trên Windows")
    def test_enforce_runs_netsh_without_shell(self):
        with mock.patch.dict(os.environ, {"SOAR_ENFORCE": "1"}), mock.patch("soc.subprocess.run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="Ok.", stderr="")
            msg = soc._enforce("block_ip", "203.0.113.9")
        args = run.call_args[0][0]
        self.assertIsInstance(args, list)
        self.assertEqual(["netsh", "advfirewall", "firewall", "add", "rule"], args[:5])
        self.assertIn("DA CHAN", msg)

    def test_invalid_and_loopback_ip_skipped(self):
        for ip in ("", "abc", "127.0.0.1", "0.0.0.0", "1.2.3.4; calc"):
            with mock.patch.dict(os.environ, {"SOAR_ENFORCE": "1"}), mock.patch("soc.subprocess.run") as run:
                self.assertIn("Bo qua", soc._enforce("block_ip", ip), ip)
                run.assert_not_called()

    def test_isolate_host_is_state_only(self):
        with mock.patch("soc.subprocess.run") as run:
            self.assertIn("Chi ghi nhan", soc._enforce("isolate_host", "10.0.0.5"))
            run.assert_not_called()

    def test_unblock_ip_dry_run_uses_delete_rule(self):
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch("soc.subprocess.run") as run:
            os.environ.pop("SOAR_ENFORCE", None)
            msg = soc._enforce("unblock_ip", "203.0.113.9")
            run.assert_not_called()
        self.assertIn("DRY-RUN", msg)
        self.assertIn('delete rule name=WinLog SOAR block 203.0.113.9', msg)


if __name__ == "__main__":
    unittest.main()
