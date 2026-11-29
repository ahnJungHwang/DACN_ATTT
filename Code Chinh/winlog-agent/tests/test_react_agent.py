import base64
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / "core"))

from react_agent import (
    tool_get_process_tree,
    tool_get_logon_history,
    tool_lookup_mitre_technique,
    execute_tool_call,
)


def test_tool_get_process_tree_and_base64_decode():
    raw_cmd = "Get-Process | Select-Object -First 5"
    b64_cmd = base64.b64encode(raw_cmd.encode("utf-16le")).decode("ascii")
    events = [
        {
            "event_ref": "E0001",
            "event_id": 4688,
            "time_created": "2026-11-29T10:00:00Z",
            "data": {
                "SubjectUserName": "NHAN-LAM",
                "ParentProcessName": r"C:\Users\ASUS\AppData\Local\Programs\Microsoft VS Code\Code.exe",
                "NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine": f"powershell.exe -NoProfile -EncodedCommand {b64_cmd}",
            },
        }
    ]
    obs = tool_get_process_tree("powershell", events)
    assert "Code.exe" in obs
    assert "powershell.exe" in obs
    assert "[GIẢI MÃ BASE64]: Get-Process" in obs


def test_tool_get_logon_history():
    events = [
        {
            "event_ref": "E0010",
            "event_id": 4625,
            "time_created": "2026-11-29T10:01:00Z",
            "data": {"TargetUserName": "victim_boss", "LogonType": "3", "IpAddress": "192.168.1.99"},
        },
        {
            "event_ref": "E0011",
            "event_id": 4624,
            "time_created": "2026-11-29T10:02:00Z",
            "data": {"TargetUserName": "victim_boss", "LogonType": "3", "IpAddress": "192.168.1.99"},
        },
    ]
    obs = tool_get_logon_history("victim_boss", events)
    assert "4624 (Thành công) = 1" in obs
    assert "4625 (Thất bại) = 1" in obs
    assert "192.168.1.99" in obs


def test_tool_lookup_mitre_technique():
    obs = tool_lookup_mitre_technique("T1059.001 PowerShell")
    assert "T1059.001" in obs
    assert "Dấu hiệu TẤN CÔNG THẬT" in obs
    assert "Dấu hiệu BÌNH THƯỜNG" in obs


def test_execute_tool_call_dispatcher():
    events = [
        {
            "event_ref": "E0001",
            "event_id": 4688,
            "time_created": "2026-11-29T10:00:00Z",
            "data": {"ParentProcessName": "explorer.exe", "NewProcessName": "cmd.exe", "CommandLine": "cmd.exe /c dir"},
        }
    ]
    out1 = execute_tool_call("get_process_tree", "cmd.exe", events)
    out2 = execute_tool_call("get_logon_history", "admin", events)
    out3 = execute_tool_call("lookup_mitre_technique", "T1003", events)
    assert "Observation [get_process_tree" in out1
    assert "Observation [get_logon_history" in out2
    assert "T1003" in out3
