"""In 3 cảnh báo mới nhất: bằng chứng AI trích dẫn và các sự kiện được đính kèm trong raw_log."""
import json
import sqlite3
from pathlib import Path

db = sqlite3.connect(Path(__file__).with_name("siem.db"))
for id_, ts, sev, raw in db.execute("SELECT id, ts, severity, raw_log FROM soc_alerts ORDER BY ts DESC LIMIT 3"):
    d = json.loads(raw)
    refs, evs = d["verdict"].get("evidence") or [], d["events"]
    print(f"\n{ts}  {sev}  {id_}")
    print(f"  AI trích dẫn {len(refs)} bằng chứng: {refs}")
    print(f"  raw_log đính kèm {len(evs)} sự kiện:")
    for e in evs:
        print(f"    {e['event_id']:>5}  {e['channel']:<12} {e['ts']}  {(e.get('summary') or '')[:60]}")
    print("  => ĐÚNG (số sự kiện = số bằng chứng)" if refs and len(evs) == len(refs) else "  => cần xem lại (cảnh báo cũ hoặc không ghép được)")
