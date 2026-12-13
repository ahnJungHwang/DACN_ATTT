"""SIEM dashboard backend cho WinLog AI Agent.

- Bắt (tee) toàn bộ output terminal của server -> đẩy lên web (Live Terminal).
- Lưu sự kiện Windows nhận từ client + kết quả phân tích AI (verdict) -> Overview/Events/Alerts.
- Đẩy realtime qua Server-Sent Events (/api/stream).

Tích hợp vào app.py chỉ cần: `import siem; siem.install(app)`.
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse

BASE = Path(__file__).resolve().parents[2]  # thư mục gốc winlog-agent (file này ở web/backend/)
WEB_DIR = BASE / "web" / "frontend"
RESULTS_DIR = BASE / "results"

HISTORY_FILES = 60          # số file results/ gần nhất nạp lúc khởi động
MAX_EVENTS = 5000
MAX_ANALYSES = 500
MAX_TERMINAL = 1500
ACTIVE_WINDOW_SEC = 300     # agent coi là "Active" nếu có tín hiệu trong 5 phút

_lock = threading.RLock()
_bus: deque = deque(maxlen=4000)      # {seq, type, data}
_seq = 0
_events: deque = deque(maxlen=MAX_EVENTS)
_analyses: deque = deque(maxlen=MAX_ANALYSES)
_terminal: deque = deque(maxlen=MAX_TERMINAL)
_agents: dict[str, dict] = {}
_seen_keys: set = set()
_totals = {"events": 0, "alerts": 0, "analyses": 0}
_boot = time.time()

# --------------------------------------------------------------- sqlite
DB_PATH = BASE / "data" / "siem.db"
_db = None


def _db_init():
    """Mở siem.db (bảng events, analyses); lỗi thì chỉ tắt lưu, dashboard vẫn chạy bằng RAM."""
    global _db
    try:
        import sqlite3
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _db = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
        _db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts TEXT, agent TEXT, data TEXT)")
        _db.execute("CREATE TABLE IF NOT EXISTS analyses (id INTEGER PRIMARY KEY, ts TEXT, agent TEXT, data TEXT)")
    except Exception as exc:
        _db = None
        print(f"[siem] sqlite tat: {exc}", flush=True)


def _db_put(table: str, items: list[dict]):
    if _db is None or not items:
        return
    try:
        with _lock:
            _db.execute("BEGIN")
            _db.executemany(f"INSERT INTO {table} (ts, agent, data) VALUES (?,?,?)",
                            [(i.get("ts", ""), i.get("agent", ""), json.dumps(i, ensure_ascii=False)) for i in items])
            for t, cap in (("events", MAX_EVENTS * 20), ("analyses", MAX_ANALYSES * 20)):
                # shortcut: chỉ giữ ~20x số dòng hiển thị, đủ cho demo; đổi sang dọn theo ngày nếu chạy dài
                _db.execute(f"DELETE FROM {t} WHERE id <= (SELECT MAX(id) FROM {t}) - ?", (cap,))
            _db.execute("COMMIT")
    except Exception as exc:
        print(f"[siem] sqlite ghi loi: {exc}", flush=True)


def _db_restore():
    """Nạp lại sự kiện/kết luận live của lần chạy trước (đánh dấu live=False = lịch sử)."""
    if _db is None:
        return
    try:
        evs = [json.loads(r[0]) for r in _db.execute(
            f"SELECT data FROM (SELECT id, data FROM events ORDER BY id DESC LIMIT {MAX_EVENTS}) ORDER BY id")]
        ans = [json.loads(r[0]) for r in _db.execute(
            f"SELECT data FROM (SELECT id, data FROM analyses ORDER BY id DESC LIMIT {MAX_ANALYSES}) ORDER BY id")]
    except Exception as exc:
        print(f"[siem] sqlite doc loi: {exc}", flush=True)
        return
    with _lock:
        have = {e["id"] for e in _events}
        evs = [e for e in evs if e["id"] not in have]
        have_a = {a["id"] for a in _analyses}
        ans = [a for a in ans if a["id"] not in have_a]
        for ev in evs:
            ev["live"] = False
            _events.append(ev)
            _seen_keys.add((ev.get("host"), ev["id"].split("|")[1], ev.get("ts"), ev.get("event_id")))
        for a in ans:
            a["live"] = False
            _analyses.append(a)
        sorted_ev = sorted(_events, key=lambda e: e["ts"])
        _events.clear()
        _events.extend(sorted_ev)
    try:  # khôi phục bộ đếm tổng từ CSDL (trước đây khởi động lại là về 0)
        n_ev = _db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        n_an = _db.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        n_al = _db.execute("SELECT COUNT(*) FROM analyses WHERE json_extract(data, '$.label') = 'ALERT'").fetchone()[0]
        with _lock:
            _totals.update(events=n_ev, analyses=n_an, alerts=n_al)
    except Exception as exc:
        print(f"[siem] khong khoi phuc duoc bo dem: {exc}", flush=True)
    for a in ans:
        _touch_agent(a["agent"], a.get("host", ""), live=False, label=a.get("label"))
    with _lock:
        for ev in evs:
            if ev.get("agent") in _agents:
                _agents[ev["agent"]]["events"] += 1


def _category_counts() -> dict:
    """Đếm sự kiện theo event_id trên TOÀN BỘ siem.db (không bị giới hạn như danh sách nạp trong RAM).
    DB tắt thì đếm từ bộ nhớ."""
    if _db is not None:
        try:
            rows = _db.execute("SELECT json_extract(data,'$.event_id') eid, COUNT(*) n FROM events GROUP BY eid").fetchall()
            return {int(r[0]): r[1] for r in rows if r[0] is not None}
        except Exception as exc:
            print(f"[siem] khong dem duoc event_id: {exc}", flush=True)
    c: dict = {}
    for e in _events:
        c[e.get("event_id")] = c.get(e.get("event_id"), 0) + 1
    return c


def _db_snapshot(limit: int = MAX_EVENTS) -> dict:
    """Chỉ dữ liệu đã lưu trong siem.db (không gồm lịch sử results/): sự kiện, kết luận, bộ đếm, máy trạm."""
    if _db is None:
        return {"events": [], "analyses": [], "agents": [], "categories": {},
                "totals": {"events": 0, "alerts": 0, "analyses": 0}}
    with _lock:
        evs = [json.loads(r[0]) for r in _db.execute(
            "SELECT data FROM (SELECT id, data FROM events ORDER BY id DESC LIMIT ?) ORDER BY id", (limit,))]
        ans = [json.loads(r[0]) for r in _db.execute("SELECT data FROM analyses ORDER BY id")]
        n_ev = _db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        per_agent = _db.execute("SELECT agent, MAX(json_extract(data,'$.host')), MIN(json_extract(data,'$.recv')),"
                                " MAX(json_extract(data,'$.recv')), COUNT(*) FROM events GROUP BY agent").fetchall()
    live = {a["client_id"]: a["status"] for a in _agent_list()}
    agents = {}
    for cid, host, first, last, n in per_agent:
        agents[cid] = {"client_id": cid, "hostname": host or cid, "first_seen": first or "", "last_seen": last or "",
                       "events": n, "alerts": 0, "last_verdict": None, "live": True,
                       "status": live.get(cid, "disconnected")}
    for a in ans:  # ans theo thứ tự cũ -> mới nên last_verdict là kết luận mới nhất
        ag = agents.get(a.get("agent"))
        if ag:
            ag["last_verdict"] = a.get("label")
            ag["alerts"] += a.get("label") == "ALERT"
    return {"events": evs, "analyses": ans, "categories": _category_counts(),
            "agents": sorted(agents.values(), key=lambda x: x["last_seen"], reverse=True),
            "totals": {"events": n_ev, "analyses": len(ans), "alerts": sum(a.get("label") == "ALERT" for a in ans)}}


# ----------------------------------------------------------------- bus
def _publish(type_: str, data) -> int:
    global _seq
    with _lock:
        _seq += 1
        _bus.append({"seq": _seq, "type": type_, "data": data})
        return _seq


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# ------------------------------------------------------------ terminal tee
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class _Tee:
    """Ghi ra stream gốc đồng thời đẩy từng dòng vào bus."""

    def __init__(self, orig, name: str):
        self._orig = orig
        self._name = name
        self._buf = ""

    def write(self, s):
        try:
            n = self._orig.write(s)
        except Exception:
            n = len(s)
        try:
            self._buf += s
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                line = _ANSI.sub("", line.rstrip("\r"))
                if line.strip():
                    item = {"ts": _now_iso(), "stream": self._name, "line": line}
                    with _lock:
                        _terminal.append(item)
                    _publish("term", item)
        except Exception:
            pass
        return n

    def flush(self):
        try:
            self._orig.flush()
        except Exception:
            pass

    def __getattr__(self, item):
        return getattr(self._orig, item)


def _install_tee():
    if not isinstance(sys.stdout, _Tee):
        sys.stdout = _Tee(sys.stdout, "stdout")
    if not isinstance(sys.stderr, _Tee):
        sys.stderr = _Tee(sys.stderr, "stderr")
    # logger của uvicorn giữ tham chiếu stderr cũ -> trỏ lại sang tee
    import logging

    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        for h in logging.getLogger(name).handlers:
            if isinstance(h, logging.StreamHandler) and not isinstance(h.stream, _Tee):
                h.stream = sys.stderr if name != "uvicorn.access" else sys.stdout


# ---------------------------------------------------- enrichment / rules
EVENT_INFO = {
    1102: ("Audit log was cleared", 13),
    4103: ("PowerShell module logging", 3),
    4104: ("PowerShell script block", 4),
    4624: ("Successful logon", 3),
    4625: ("Failed logon", 5),
    4634: ("Logoff", 2),
    4648: ("Logon with explicit credentials", 6),
    4662: ("Operation performed on object", 5),
    4672: ("Special privileges assigned", 3),
    4688: ("New process created", 3),
    4697: ("Service installed", 9),
    4698: ("Scheduled task created", 9),
    4699: ("Scheduled task deleted", 6),
    4702: ("Scheduled task updated", 6),
    4720: ("User account created", 10),
    4722: ("User account enabled", 6),
    4724: ("Password reset attempt", 8),
    4726: ("User account deleted", 8),
    4728: ("Member added to global group", 8),
    4732: ("Member added to local group", 10),
    4738: ("User account changed", 5),
    4740: ("Account locked out", 9),
    4768: ("Kerberos TGT requested", 3),
    4769: ("Kerberos service ticket requested", 3),
    4776: ("NTLM credential validation", 4),
    7045: ("New service installed", 9),
}

SUSPICIOUS = [
    (r"mimikatz|sekurlsa|lsadump", "Credential dumping tool (Mimikatz)"),
    (r"procdump.*lsass|lsass.*(dmp|dump)|comsvcs.*minidump", "LSASS memory dump"),
    (r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}", "PowerShell encoded command"),
    (r"invoke-expression|\biex\b|downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b", "PowerShell download/execute"),
    (r"frombase64string", "Base64 payload decoding"),
    (r"certutil.*-urlcache|bitsadmin.*/transfer", "LOLBin file download"),
    (r"vssadmin.*delete\s+shadows|wbadmin.*delete|bcdedit.*recoveryenabled", "Backup / shadow-copy destruction"),
    (r"net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators.*/add", "Local account / admin group tampering"),
    (r"schtasks.*/create", "Scheduled task persistence"),
    (r"reg(\.exe)?\s+(add|save).*(\\run\b|sam|security|system)", "Registry persistence / hive dump"),
    (r"-nop\b.*-w(indowstyle)?\s+hidden|-w(indowstyle)?\s+hidden.*-nop", "Hidden PowerShell"),
    (r"amsiutils|amsiinitfailed|set-mppreference.*disable", "Defense evasion (AMSI / Defender)"),
]
_SUSP_RE = [(re.compile(p, re.I | re.S), label) for p, label in SUSPICIOUS]

LOGON_TYPES = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
               "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive"}


def _g(d: dict, *keys, default=""):
    for k in keys:
        v = d.get(k)
        if v not in (None, "", "-"):
            return str(v)
    return default


def _enrich(raw: dict, agent: str, live: bool, recv_iso: str) -> dict:
    """raw: {time, host, channel, provider, record_id, event_id, data}."""
    eid = int(raw.get("event_id") or 0)
    data = raw.get("data") or {}
    title, level = EVENT_INFO.get(eid, (f"Event {eid}", 2))

    user = _g(data, "TargetUserName", "SubjectUserName", "UserName", "User")
    ip = _g(data, "IpAddress", "SourceNetworkAddress", "SourceAddress")
    cmd = _g(data, "CommandLine", "ScriptBlockText", "Payload", "ContextInfo")
    proc = _g(data, "NewProcessName", "Image", "ProcessName")

    if eid == 4688:
        summary = f"{proc.split(chr(92))[-1] or 'process'} <- {_g(data, 'ParentProcessName').split(chr(92))[-1] or '?'}"
        if cmd:
            summary += f"  |  {cmd[:140]}"
        user = _g(data, "SubjectUserName", default=user)
    elif eid in (4624, 4625, 4648, 4776):
        lt = LOGON_TYPES.get(_g(data, "LogonType"), _g(data, "LogonType"))
        summary = f"{user or '?'}" + (f" from {ip}" if ip else "") + (f"  (logon type {lt})" if lt else "")
        if eid == 4625 and _g(data, "SubStatus", "Status"):
            summary += f"  status {_g(data, 'SubStatus', 'Status')}"
    elif eid == 4104:
        summary = " ".join(cmd.split())[:180] or "PowerShell script block"
    elif eid in (4720, 4722, 4726, 4732, 4728, 4738, 4740, 4724):
        summary = f"{_g(data, 'TargetUserName', 'MemberName')} by {_g(data, 'SubjectUserName')}"
    elif eid in (4698, 4699, 4702):
        summary = f"task {_g(data, 'TaskName')} by {_g(data, 'SubjectUserName')}"
    elif eid in (4697, 7045):
        summary = f"service {_g(data, 'ServiceName')}  {_g(data, 'ServiceFileName', 'ImagePath')[:120]}"
    else:
        summary = " ".join(f"{k}={str(v)[:40]}" for k, v in list(data.items())[:4])

    # luật phát hiện bổ sung -> nâng mức cảnh báo
    rule = title
    hay = " ".join([cmd, _g(data, "ParentProcessName"), proc])
    for rx, label in _SUSP_RE:
        if rx.search(hay):
            rule = f"{label}"
            level = max(level, 12)
            break

    return {
        "id": f"{agent}|{raw.get('record_id')}|{raw.get('time')}|{eid}",
        "ts": raw.get("time") or recv_iso,
        "recv": recv_iso,
        "live": live,
        "agent": agent,
        "host": raw.get("host") or "unknown",
        "channel": raw.get("channel") or "",
        "event_id": eid,
        "title": title,
        "rule": rule,
        "level": level,
        "user": user,
        "ip": ip,
        "summary": summary[:300],
        "data": {k: (str(v)[:600]) for k, v in data.items()},
    }


def _strip_ns(xml: str) -> str:
    return re.sub(r"\sxmlns(:\w+)?=(['\"]).*?\2", "", xml)


def parse_events_xml(xml: str, channel_hint: str = "") -> list[dict]:
    """Parse chuỗi <Events>...</Events> của client thành list raw event."""
    out: list[dict] = []
    if not xml or "<Event" not in xml:
        return out
    try:
        root = ET.fromstring(_strip_ns(xml))
    except ET.ParseError:
        try:
            root = ET.fromstring("<Events>" + _strip_ns(xml) + "</Events>")
        except ET.ParseError:
            return out
    nodes = [root] if root.tag == "Event" else root.iter("Event")
    for ev in nodes:
        sysn = ev.find("System")
        if sysn is None:
            continue
        prov = sysn.find("Provider")
        tc = sysn.find("TimeCreated")
        eid = (sysn.findtext("EventID") or "0").strip()
        data: dict = {}
        ed = ev.find("EventData")
        if ed is not None:
            for i, d in enumerate(ed.findall("Data")):
                data[d.get("Name") or f"Data{i}"] = (d.text or "").strip()
        ud = ev.find("UserData")
        if ud is not None:
            for el in ud.iter():
                if el is not ud and len(el) == 0 and (el.text or "").strip():
                    data[el.tag] = el.text.strip()
        out.append({
            "time": tc.get("SystemTime") if tc is not None else None,
            "host": sysn.findtext("Computer"),
            "channel": sysn.findtext("Channel") or channel_hint,
            "provider": prov.get("Name") if prov is not None else "",
            "record_id": sysn.findtext("EventRecordID"),
            "event_id": int(eid) if eid.isdigit() else 0,
            "data": data,
        })
    return out


# ---------------------------------------------------------------- store
def _touch_agent(client_id: str, hostname: str, *, events=0, alerts=0, label=None, live=True):
    with _lock:
        a = _agents.setdefault(client_id, {
            "client_id": client_id, "hostname": hostname, "first_seen": _now_iso(),
            "last_seen": _now_iso(), "last_ts": 0.0, "events": 0, "alerts": 0,
            "last_verdict": None, "live": live,
        })
        if hostname and hostname != "unknown":
            a["hostname"] = hostname
        if live:
            a["last_seen"] = _now_iso()
            a["last_ts"] = time.time()
            a["live"] = True
        a["events"] += events
        a["alerts"] += alerts
        if label:
            a["last_verdict"] = label
        return dict(a)


def _store_events(raws: list[dict], agent: str, live: bool, recv_iso: str) -> list[dict]:
    added = []
    with _lock:
        for raw in raws:
            ev = _enrich(raw, agent, live, recv_iso)
            key = (raw.get("host"), raw.get("record_id"), raw.get("time"), raw.get("event_id"))
            if raw.get("record_id") and key in _seen_keys:
                continue
            _seen_keys.add(key)
            _events.append(ev)
            added.append(ev)
        if live:
            _totals["events"] += len(added)
    if live:
        _db_put("events", added)
    return added


def record_events(client_id: str, hostname: str, security_xml: str, powershell_xml: str, system_xml: str = ""):
    """Gọi khi server nhận log mới từ client (Security, PowerShell và System, ví dụ 7045 cài service)."""
    try:
        raws = (parse_events_xml(security_xml, "Security")
                + parse_events_xml(powershell_xml, "Microsoft-Windows-PowerShell/Operational")
                + parse_events_xml(system_xml, "System"))
        added = _store_events(raws, client_id, True, _now_iso())
        _touch_agent(client_id, hostname, events=len(added))
        for ev in added:
            _publish("event", ev)
        _publish("agent", _agent_list())
    except Exception as exc:  # không bao giờ làm hỏng luồng ingest
        print(f"[siem] record_events error: {exc}", flush=True)


def heartbeat(client_id: str, hostname: str):
    try:
        _touch_agent(client_id, hostname)
        _publish("agent", _agent_list())
    except Exception:
        pass


def record_verdict(client_id: str, hostname: str, verdict: dict, *, status: str = "OK",
                   elapsed: float | None = None, model: str = "", live: bool = True, ts: str | None = None):
    """Gọi sau khi AI phân tích xong."""
    try:
        label = (verdict or {}).get("label", "UNKNOWN")
        item = {
            "id": f"{client_id}|{ts or time.time()}",
            "ts": ts or _now_iso(),
            "live": live,
            "agent": client_id,
            "host": hostname,
            "label": label,
            "status": status,
            "reason": (verdict or {}).get("reason", ""),
            "stages": (verdict or {}).get("detected_stages", []) or [],
            "evidence": (verdict or {}).get("evidence_refs", []) or [],
            "source": (verdict or {}).get("decision_source", ""),  # rule / ai / rule+ai
            "elapsed": elapsed,
            "model": model,
        }
        with _lock:
            _analyses.append(item)
            if live:
                _totals["analyses"] += 1
                if label == "ALERT":
                    _totals["alerts"] += 1
        if live:
            _db_put("analyses", [item])
            if label == "ALERT":
                try:
                    import soc
                    soc.on_verdict(item, [e for e in list(_events)[-300:] if e["agent"] == client_id][-5:])
                except Exception as exc:
                    print(f"[soc] luu canh bao loi: {exc}", flush=True)
        _touch_agent(client_id, hostname, alerts=1 if (label == "ALERT" and live) else 0, label=label, live=live)
        _publish("analysis", item)
        _publish("agent", _agent_list())
    except Exception as exc:
        print(f"[siem] record_verdict error: {exc}", flush=True)


def _agent_list() -> list[dict]:
    now = time.time()
    with _lock:
        out = []
        for a in _agents.values():
            d = dict(a)
            d["status"] = "active" if (now - a.get("last_ts", 0)) < ACTIVE_WINDOW_SEC else "disconnected"
            out.append(d)
    out.sort(key=lambda x: x["last_seen"], reverse=True)
    return out


# -------------------------------------------------------------- history
def _load_history():
    """Nạp kết quả cũ trong results/ để dashboard có dữ liệu ngay khi mở."""
    if not RESULTS_DIR.is_dir():
        return
    files = sorted(RESULTS_DIR.glob("*/*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:HISTORY_FILES]
    for f in reversed(files):
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        res = doc.get("result") or {}
        case = res.get("case_id") or f.parent.name
        recv = datetime.fromtimestamp(f.stat().st_mtime, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        evs = doc.get("events") or []
        _store_events(evs, case, False, recv)
        host = (evs[0].get("host") if evs else None) or case
        if res.get("verdict"):
            record_verdict(case, host, res["verdict"], status=res.get("analysis_status", "OK"),
                           elapsed=res.get("elapsed_seconds"), model=res.get("model", ""), live=False, ts=recv)
        _touch_agent(case, host, events=0, live=False)
    # sắp xếp lại theo thời gian sự kiện
    with _lock:
        sorted_ev = sorted(_events, key=lambda e: e["ts"])
        _events.clear()
        _events.extend(sorted_ev)
    # history không tính vào "live" counters
    with _lock:
        for a in _agents.values():
            a["events"] = sum(1 for e in _events if e["agent"] == a["client_id"])


# ------------------------------------------------------------ shutdown
_stop = threading.Event()


def _hook_server_shutdown():
    """Ctrl+C tắt server gọn, không còn 'ERROR: Cancel 0 running task(s), timeout graceful shutdown exceeded'.

    Hai nguyên nhân cũ:
    1. uvicorn (>= 0.2x) đăng ký signal handler `self.handle_exit` TRƯỚC khi nạp app.py, nên bọc
       Server.handle_exit không bao giờ có tác dụng -> stream SSE của trang SIEM không được báo dừng.
    2. Đóng kết nối HTTPS phải chờ client đáp lại TLS close_notify (tới 30 s); trình duyệt / client
       giữ keep-alive thường không đáp -> uvicorn chờ tới hết --timeout-graceful-shutdown.

    Cách sửa: bọc Server.shutdown (được tra cứu lúc chạy nên chắc chắn có hiệu lực):
    - đặt _stop ngay khi bắt đầu tắt -> các stream SSE kết thúc trong <= 0.5 s;
    - kết nối đã trả lời XONG và không còn dữ liệu chờ gửi -> abort() (bỏ bắt tay TLS close_notify).
      Kết nối đang xử lý dở (vd AI đang phân tích) KHÔNG bị đụng tới, vẫn chờ như bình thường."""
    try:
        from uvicorn.server import Server
    except Exception:
        return
    if getattr(Server.shutdown, "_siem_wrapped", False):
        return
    orig = Server.shutdown

    async def _abort_idle_connections(server):
        await asyncio.sleep(0.6)  # cho stream SSE kịp kết thúc & phản hồi cuối kịp gửi
        while server.server_state.connections:
            for conn in list(server.server_state.connections):
                cycle = getattr(conn, "cycle", None)
                transport = getattr(conn, "transport", None)
                if transport is None or (cycle is not None and not getattr(cycle, "response_complete", False)):
                    continue  # còn đang xử lý request -> để uvicorn chờ như thường
                try:
                    if transport.get_write_buffer_size() == 0:  # không làm mất dữ liệu chưa gửi
                        transport.abort()
                except Exception:
                    pass
            await asyncio.sleep(0.2)

    async def shutdown(self, *args, **kwargs):
        _stop.set()
        task = asyncio.ensure_future(_abort_idle_connections(self))
        try:
            return await orig(self, *args, **kwargs)
        finally:
            task.cancel()

    shutdown._siem_wrapped = True
    Server.shutdown = shutdown


# ----------------------------------------------------------------- API
def install(app: FastAPI):
    _install_tee()
    _hook_server_shutdown()
    _load_history()
    _db_init()
    _db_restore()
    import soc
    soc.install(app)
    # cảnh báo có từ trước (lịch sử results/, SQLite cũ) cũng phải có dòng trong soc_alerts để bấm được nút SOAR
    for a in list(_analyses):
        if a.get("label") == "ALERT":
            try:
                soc.on_verdict(a, [e for e in _events if e["agent"] == a["agent"]][-5:])
            except Exception as exc:
                print(f"[soc] nap canh bao cu loi: {exc}", flush=True)

    @app.on_event("shutdown")
    def _on_shutdown():
        _stop.set()

    @app.on_event("startup")
    async def _quiet_conn_reset():
        # Windows (Proactor) in traceback "ConnectionResetError [WinError 10054]" mỗi khi
        # trình duyệt/client tự đóng kết nối -> vô hại, ẩn đi cho terminal gọn.
        loop = asyncio.get_running_loop()
        prev = loop.get_exception_handler()

        def handler(lp, ctx):
            exc = ctx.get("exception")
            if isinstance(exc, (ConnectionResetError, ConnectionAbortedError)):
                return
            if prev:
                prev(lp, ctx)
            else:
                lp.default_exception_handler(ctx)

        loop.set_exception_handler(handler)

    from fastapi.staticfiles import StaticFiles
    if (WEB_DIR / "css").exists():
        app.mount("/css", StaticFiles(directory=str(WEB_DIR / "css")), name="css")
    if (WEB_DIR / "js").exists():
        app.mount("/js", StaticFiles(directory=str(WEB_DIR / "js")), name="js")
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.middleware("http")
    async def _revalidate_static(request: Request, call_next):
        # no-cache: trình duyệt luôn hỏi lại server (ETag -> 304 nếu không đổi), tránh chạy app.js cũ sau khi sửa code
        resp = await call_next(request)
        if request.url.path.startswith(("/js/", "/css/", "/static/")):
            resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.get("/dashboard", include_in_schema=False)
    def dashboard():
        f = WEB_DIR / "index.html"
        if not f.exists():
            return HTMLResponse("<h3>Thiếu web/frontend/index.html</h3>", status_code=404)
        return FileResponse(f, headers={"Cache-Control": "no-store"})

    @app.get("/api/state", include_in_schema=False)
    def state(limit: int = Query(2000, le=MAX_EVENTS)):
        with _lock:
            return {
                "server_time": _now_iso(),
                "uptime": int(time.time() - _boot),
                "seq": _seq,
                "totals": dict(_totals),
                "categories": _category_counts(),
                "events": list(_events)[-limit:],
                "analyses": list(_analyses),
                "agents": _agent_list(),
                "terminal": list(_terminal),
            }

    @app.get("/api/db", include_in_schema=False)
    def db_snapshot(limit: int = Query(MAX_EVENTS, le=MAX_EVENTS)):
        """Dữ liệu cho chế độ Mock Data: toàn bộ lấy từ CSDL siem.db."""
        d = _db_snapshot(limit)
        with _lock:
            d["terminal"] = list(_terminal)
        return d

    @app.get("/api/stream", include_in_schema=False)
    async def stream(request: Request, since: int = -1):
        # trình duyệt tự kết nối lại kèm Last-Event-ID -> tiếp tục đúng chỗ, không mất dữ liệu
        hdr = request.headers.get("last-event-id", "")
        if hdr.isdigit():
            since = int(hdr)

        async def gen():
            last = _seq if since < 0 else since
            idle = 0
            started = time.time()
            yield "retry: 2000\n\n"
            # tự đóng khi server tắt / client ngắt / sau 5 phút (trình duyệt tự nối lại)
            while not _stop.is_set() and time.time() - started < 300:
                if await request.is_disconnected():
                    break
                with _lock:
                    batch = [m for m in _bus if m["seq"] > last]
                if batch:
                    idle = 0
                    for m in batch:
                        last = m["seq"]
                        yield f"id: {m['seq']}\nevent: {m['type']}\ndata: {json.dumps(m['data'], ensure_ascii=False)}\n\n"
                else:
                    idle += 1
                    if idle >= 20:   # keep-alive ~10s
                        idle = 0
                        yield ": ping\n\n"
                await asyncio.sleep(0.5)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
