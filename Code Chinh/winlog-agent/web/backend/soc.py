"""SOC API cho dashboard: hàng đợi cảnh báo, KPI, SOAR action lưu trong SQLite (data/siem.db, bảng soc_alerts).

Cảnh báo đến từ siem.record_verdict (nhãn ALERT) qua on_verdict().
SOAR action (isolate/block...) CHỈ cập nhật trạng thái trong DB, không tác động gì lên máy hay tường lửa.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

BASE = Path(__file__).resolve().parents[2]
DB_PATH = BASE / "data" / "siem.db"

_lock = threading.RLock()
_db: sqlite3.Connection | None = None
OPEN = ("New", "Investigating")
ACTIONS = {  # action -> (trạng thái mới, nhãn ghi log)
    "isolate_host": ("Contained", "Isolate Host"),
    "block_ip": ("Contained", "Block Source IP"),
    "unblock_ip": ("Investigating", "Unblock Source IP"),
    "assign": ("Investigating", "Assign to Analyst"),
    "false_positive": ("False Positive", "Mark as False Positive"),
}
COLS = ("id", "ts", "severity", "status", "host", "src_ip", "dest_ip", "mitre", "title",
        "raw_log", "ai_label", "ai_conf", "ai_reason", "assignee", "actions", "closed_ts")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d: datetime) -> str:
    return d.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _conn() -> sqlite3.Connection:
    global _db
    if _db is None:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _db = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
        _db.row_factory = sqlite3.Row
        _db.execute("CREATE TABLE IF NOT EXISTS soc_alerts (id TEXT PRIMARY KEY, ts TEXT, severity TEXT, status TEXT,"
                    " host TEXT, src_ip TEXT, dest_ip TEXT, mitre TEXT, title TEXT, raw_log TEXT, ai_label TEXT,"
                    " ai_conf REAL, ai_reason TEXT, assignee TEXT, actions TEXT, closed_ts TEXT)")
    return _db


def _insert(row: dict):
    with _lock:
        _conn().execute(f"INSERT OR IGNORE INTO soc_alerts ({','.join(COLS)}) VALUES ({','.join('?' * len(COLS))})",
                        [row.get(c) for c in COLS])


def _row(**kw) -> dict:
    base = {"status": "New", "assignee": "", "actions": "[]", "closed_ts": None, "dest_ip": "", "src_ip": ""}
    base.update(kw)
    return base


def on_verdict(item: dict, recent_events: list[dict]):
    """Gọi từ siem.record_verdict khi AI/luật kết luận ALERT (chạy thật)."""
    stages = item.get("stages") or []
    mitre = ", ".join(sorted(set(re.findall(r"T\d{4}(?:\.\d{3})?", " ".join(map(str, stages)))))) or "N/A"
    n = len(stages)
    sev = "Critical" if n >= 3 else "High" if n == 2 else "Medium"
    ip = next((e["ip"] for e in reversed(recent_events) if e.get("ip")), "")
    _insert(_row(
        id=item["id"], ts=item["ts"], severity=sev, host=item.get("host") or item.get("agent", ""), src_ip=ip, mitre=mitre,
        title=(item.get("reason") or "ALERT")[:120],
        raw_log=json.dumps({"verdict": {k: item.get(k) for k in ("label", "reason", "stages", "evidence", "source", "model")},
                            "events": recent_events}, ensure_ascii=False),
        ai_label="True Positive", ai_conf=item.get("confidence"), ai_reason=item.get("reason", "")))


def _enforce(action: str, src_ip: str) -> str:
    """Mô tả việc đã/sẽ làm trên máy chủ. Mặc định chỉ ghi nhận (DRY-RUN); đặt SOAR_ENFORCE=1 mới chạy thật.

    block_ip thêm luật tường lửa chặn CHIỀU VÀO từ IP nguồn: nếu IP đó là Client Agent thì server cũng ngừng nhận log của máy đó.
    isolate_host chưa có cơ chế thật (cần agent/EDR) nên chỉ ghi nhận trạng thái."""
    if action == "isolate_host":
        return "Chi ghi nhan trang thai: chua co co che cach ly may (can agent/EDR)"
    if action not in ("block_ip", "unblock_ip"):
        return ""
    try:
        ip = ipaddress.ip_address(src_ip)
    except ValueError:
        return "Bo qua: canh bao nay khong co IP nguon hop le de chan"
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return f"Bo qua: khong chan dia chi {ip}"
    name = f"WinLog SOAR block {ip}"
    if action == "block_ip":
        cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in", "action=block", f"remoteip={ip}"]
        ok_head, fail_head, extra = "DA CHAN", "LOI KHI CHAN", f' (go bo: netsh advfirewall firewall delete rule name="{name}")'
    else:  # unblock_ip: go luat tuong lua da them o tren
        cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"]
        ok_head, fail_head, extra = "DA GO CHAN", "LOI KHI GO CHAN", ""
    if os.getenv("SOAR_ENFORCE") != "1" or sys.platform != "win32":
        return "DRY-RUN (chua chay that; dat SOAR_ENFORCE=1 de bat): " + " ".join(cmd)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        out = (r.stdout or r.stderr).strip()[:120]
        head = ok_head if r.returncode == 0 else fail_head
        return f'{head} {ip}{extra} {out}'
    except Exception as exc:
        return f"{fail_head} {ip}: {exc}"


class ActionBody(BaseModel):
    action: str
    analyst: str = "analyst01"


def install(app: FastAPI):
    @app.get("/api/alerts")
    def alerts(severity: str = "", status: str = "", q: str = "", limit: int = Query(200, le=1000)):
        sql, args = "SELECT * FROM soc_alerts WHERE 1=1", []
        if severity:
            sql += " AND severity=?"; args.append(severity)
        if status:
            sql += " AND status=?"; args.append(status)
        if q:  # tìm theo Alert ID, hostname, IP, MITRE
            sql += " AND (id LIKE ? OR host LIKE ? OR src_ip LIKE ? OR dest_ip LIKE ? OR mitre LIKE ?)"
            args += [f"%{q}%"] * 5
        with _lock:
            rows = _conn().execute(sql + " ORDER BY ts DESC LIMIT ?", args + [limit]).fetchall()
        return [{k: r[k] for k in COLS if k != "raw_log"} for r in rows]

    @app.get("/api/alerts/{alert_id}")
    def detail(alert_id: str):
        with _lock:
            r = _conn().execute("SELECT * FROM soc_alerts WHERE id=?", (alert_id,)).fetchone()
        if not r:
            raise HTTPException(404, "Không có cảnh báo này")
        d = {k: r[k] for k in COLS}
        d["raw_log"] = json.loads(d["raw_log"] or "{}")
        d["actions"] = json.loads(d["actions"] or "[]")
        return d

    @app.post("/api/alerts/{alert_id}/action")
    def action(alert_id: str, body: ActionBody):
        if body.action not in ACTIONS:
            raise HTTPException(400, f"action phải là một trong {list(ACTIONS)}")
        status, label = ACTIONS[body.action]
        with _lock:
            r = _conn().execute("SELECT actions, src_ip FROM soc_alerts WHERE id=?", (alert_id,)).fetchone()
            if not r:
                raise HTTPException(404, "Không có cảnh báo này")
            log = json.loads(r["actions"] or "[]") + [{"ts": _iso(_now()), "action": label, "by": body.analyst,
                                                         "detail": _enforce(body.action, r["src_ip"])}]
            closed = _iso(_now()) if status in ("Contained", "False Positive") else None
            _conn().execute("UPDATE soc_alerts SET status=?, actions=?, closed_ts=COALESCE(?, closed_ts),"
                            " assignee=CASE WHEN ?='assign' THEN ? ELSE assignee END WHERE id=?",
                            (status, json.dumps(log), closed, body.action, body.analyst, alert_id))
        return {"id": alert_id, "status": status, "actions": log}

    @app.get("/api/stats")
    def stats():
        since = _iso(_now() - timedelta(hours=24))
        with _lock:
            rows = _conn().execute("SELECT ts, severity, status, mitre, closed_ts FROM soc_alerts WHERE ts>=?", (since,)).fetchall()
            closed = _conn().execute("SELECT ts, closed_ts FROM soc_alerts WHERE closed_ts IS NOT NULL").fetchall()
        mttr = [(_parse(c["closed_ts"]) - _parse(c["ts"])).total_seconds() / 60 for c in closed]
        now = _now()
        hours = [(now - timedelta(hours=i)).strftime("%H:00") for i in range(23, -1, -1)]
        series = {s: dict.fromkeys(hours, 0) for s in ("Critical", "High", "Medium", "Low")}
        for r in rows:
            h = _parse(r["ts"]).strftime("%H:00")
            if h in series.get(r["severity"], {}):
                series[r["severity"]][h] += 1
        top = Counter(m.strip() for r in rows for m in (r["mitre"] or "").split(",") if m.strip() and m.strip() != "N/A")
        try:  # endpoint lấy từ agent đang gửi log về SIEM
            import siem
            ag = siem._agent_list()
        except Exception:
            ag = []
        online = sum(1 for a in ag if a["status"] == "active")
        return {"alerts_24h": len(rows), "critical_open": sum(1 for r in rows if r["severity"] == "Critical" and r["status"] in OPEN),
                "mttr_minutes": round(sum(mttr) / len(mttr), 1) if mttr else 0,
                "endpoints_online": online, "endpoints_offline": len(ag) - online,
                "hourly": {"labels": hours, "series": {s: list(v.values()) for s, v in series.items()}},
                "top_mitre": top.most_common(8)}
