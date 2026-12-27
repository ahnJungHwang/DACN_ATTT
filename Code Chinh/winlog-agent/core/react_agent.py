"""
ReAct Agent (Reasoning + Acting) cho hệ thống WinLog AI SOC.

Thay vì mô hình ngôn ngữ nhỏ (Qwen 2.5 / LLaMA 3.2) chỉ đọc log và phân loại 1 lượt (Single-pass),
khi vòng 1 kết luận ALERT hoặc UNKNOWN, Agent vận hành theo vòng lặp ReAct (tối đa REACT_MAX_STEPS lần gọi công cụ,
mỗi lượt MỘT công cụ, kết quả được đưa lại cho lượt sau):
  1. Thought (Suy nghĩ): Phân tích điểm nghi vấn trong lô log và quyết định cần kiểm tra thêm ngữ cảnh gì.
  2. Action (Gọi Tool): Chọn MỘT công cụ tra cứu ngữ cảnh nội bộ, hoặc 'final' để kết luận:
     - get_process_tree(query): Truy vết quan hệ tiến trình cha -> tiến trình con, giải mã Base64 nếu là lệnh hợp lệ (VS Code / IDE / Windows).
     - get_logon_history(query): Tra cứu lịch sử đăng nhập thành công (4624), thất bại (4625), tường minh (4648) của User hoặc IP trong toàn bộ phiên.
     - lookup_mitre_technique(query): Tra cứu đặc tả kỹ thuật MITRE ATT&CK và bộ tiêu chí phân biệt Tấn công thật vs Báo động giả (Benign Baseline).
  3. Observation (Quan sát): Thu nhận kết quả trả về từ các Tool.
  4. Final Verdict (Kết luận): Đưa ra phán quyết cuối cùng (ALERT hoặc NORMAL) dựa trên bằng chứng đã xác minh.
"""
from __future__ import annotations

import base64
import json
import os
import re
from typing import Literal

import requests
from pydantic import BaseModel, ConfigDict, Field


# ==============================================================================
# CƠ SỞ TRI THỨC MITRE ATT&CK & TIÊU CHÍ CHỐNG BÁO ĐỘNG GIẢ (MITRE KNOWLEDGE BASE)
# ==============================================================================
MITRE_KNOWLEDGE_BASE: dict[str, dict[str, str]] = {
    "T1110": {
        "name": "Brute Force (Dò mật khẩu / Password Spraying)",
        "event_ids": "4625 (Failed Logon), 4624 (Successful Logon)",
        "true_positive": "Từ 3 lần 4625 trở lên qua mạng (LogonType 3/10) hoặc >= 5 lần tương tác (LogonType 2) trong 5 phút nhắm vào cùng tài khoản hoặc từ cùng IP.",
        "false_positive": "Chỉ có 1-2 lần gõ sai mật khẩu rồi đăng nhập thành công, hoặc sự kiện 4624/4688 không hề có 4625.",
    },
    "T1059.001": {
        "name": "PowerShell Command and Scripting Interpreter",
        "event_ids": "4104 (ScriptBlock Logging), 4688 (Process Creation), 400/800",
        "true_positive": "Chứa DownloadString, Invoke-WebRequest tải file từ IP/URL lạ, IEX thực thi mã từ xa, hoặc Base64 giải mã ra payload độc hại (reverse shell, bypass AMSI, reflection).",
        "false_positive": "PowerShell khởi động engine bình thường (Registry, Alias, Environment, FileSystem), hoặc lệnh -EncodedCommand do VS Code / IDE / quản trị viên chạy Get-Process, Get-ChildItem, prompt.",
    },
    "T1003": {
        "name": "OS Credential Dumping (Trích xuất mật khẩu LSASS / SAM)",
        "event_ids": "4688, 4104, 4656/4663",
        "true_positive": "Sử dụng Mimikatz, sekurlsa::logonpasswords, procdump.exe -ma lsass.exe, comsvcs.dll MiniDump, hoặc reg save HKLM\\SAM.",
        "false_positive": "Hoạt động Enumerate Credentials (Event 5379/5382) do chính tài khoản máy trạm hoặc trình duyệt Chrome/Edge/Windows Credential Manager đọc bộ nhớ đệm hợp lệ.",
    },
    "T1136": {
        "name": "Create Account & Privilege Escalation (T1136 / T1098)",
        "event_ids": "4720, 4722, 4728, 4732, 4756, 4688",
        "true_positive": "Tạo tài khoản mới (net user /add) đi kèm lệnh thêm vào nhóm Administrators (net localgroup Administrators /add) hoặc được gọi từ tiến trình từ xa (wmiprvse, psexec, cmd từ dịch vụ lạ).",
        "false_positive": "Quản trị viên IT tạo tài khoản nhân viên bình thường không thêm vào nhóm Administrators, hoặc dịch vụ svchost.exe / explorer.exe liệt kê nhóm cục bộ (Event 4798/4799).",
    },
    "T1547.001": {
        "name": "Boot or Logon Autostart Execution: Registry Run Keys / Scheduled Task (T1053.005)",
        "event_ids": "4688, 4104, 4698, 7045",
        "true_positive": "Thêm khóa CurrentVersion\\Run hoặc schtasks /create trỏ tới thư mục tạm (C:\\Users\\Public, C:\\Windows\\Temp, AppData) hoặc chạy powershell/cmd ẩn.",
        "false_positive": "Các tác vụ định kỳ của Microsoft Edge Update, OneDrive, Windows Defender hoặc phần mềm văn phòng có chữ ký hợp lệ trong Program Files.",
    },
    "T1562.001": {
        "name": "Impair Defenses & Clear Windows Event Logs (T1562 / T1070.001)",
        "event_ids": "1102, 104, 4688, 4104, 4719",
        "true_positive": "Thực thi wevtutil cl Security/System, Clear-EventLog, Set-MpPreference -DisableRealtimeMonitoring $true, hoặc sc stop WinDefend.",
        "false_positive": "Tiến trình hệ thống TiWorker.exe / TrustedInstaller thay đổi DACL/Auditing (Event 4907) trên các gói cập nhật Windows Servicing (.cat) trong C:\\Windows\\WinSxS.",
    },
    "T1218": {
        "name": "System Binary Proxy Execution (LOLBAS / Certutil / Bitsadmin / Mshta)",
        "event_ids": "4688, 4104",
        "true_positive": "Dùng certutil -urlcache -split -f http..., bitsadmin /transfer, mshta vbscript/http, rundll32 javascript để tải hoặc giải mã payload.",
        "false_positive": "Dùng certutil -hashfile để kiểm tra mã băm SHA256 của tệp nội bộ mà không tải từ URL bên ngoài.",
    },
    "T1069": {
        "name": "Account / Permission Groups Discovery (T1087 / T1069)",
        "event_ids": "4798, 4799, 4688, 4104",
        "true_positive": "net.exe / net1.exe / whoami / PowerShell / cmd / wmic liệt kê tài khoản hoặc nhóm đặc quyền "
                         "(net localgroup administrators, whoami /groups), kể cả khi đứng một mình.",
        "false_positive": "Dịch vụ Windows nằm ngay trong C:\\Windows\\System32 (svchost, LogonUI) hoặc phần mềm cài trong "
                          "Program Files liệt kê nhóm khi khởi động / đăng nhập.",
    },
    "T1569.002": {
        "name": "Lateral Movement: Service Execution / Remote Services (T1569.002 / T1021)",
        "event_ids": "7045, 4624 (LogonType 3), 4648, 4688",
        "true_positive": "Dịch vụ mới tên ngẫu nhiên hoặc ImagePath là cmd / powershell / file trong ADMIN$ (kiểu PsExec), "
                         "kèm đăng nhập mạng LogonType 3 hoặc 4648 dùng thông tin xác thực khác.",
        "false_positive": "Trình cài đặt phần mềm có chữ ký tạo dịch vụ trỏ vào Program Files.",
    },
    "T1053.005": {
        "name": "Scheduled Task (T1053.005)",
        "event_ids": "4698, 4688",
        "true_positive": "schtasks /create hoặc 4698 có lệnh chạy powershell -enc / cmd / file trong Temp, Public, AppData.",
        "false_positive": "Tác vụ cập nhật của Microsoft, Google, Adobe trỏ vào Program Files.",
    },
    "T1070.001": {
        "name": "Indicator Removal: Clear Windows Event Logs (T1070.001)",
        "event_ids": "1102, 104, 4688",
        "true_positive": "Sự kiện 1102 / 104, hoặc lệnh wevtutil cl, Clear-EventLog.",
        "false_positive": "Gần như không có: xoá nhật ký luôn cần quản trị viên xác nhận.",
    },
}
# "true_positive" / "false_positive" là TIÊU CHÍ DO NHÓM SOẠN dựa trên tài liệu MITRE ATT&CK và Microsoft, không phải nội
# dung gốc của MITRE -> tool ghi rõ điều này để không trình bày nhầm là tri thức chuẩn.


# ==============================================================================
# 3 CÔNG CỤ ĐIỀU TRA NGỮ CẢNH CỦA REACT AGENT (CONTEXT INVESTIGATION TOOLS)
# ==============================================================================
_WRAPPED_CALL = re.compile(r"^\s*(?:get_process_tree|get_logon_history|lookup_mitre_technique)\s*\((.*)\)\s*$", re.S)


def clean_query(query: str) -> str:
    """Mô hình 3B hay ghi cả cú pháp hàm vào query ('get_process_tree('x.exe')') -> chỉ giữ giá trị cần tìm."""
    q = (query or "").strip()
    m = _WRAPPED_CALL.match(q)
    if m:
        q = m.group(1).strip()
    return q.strip("'\" ")


def _tokens(query: str) -> list[str]:
    """Tách query thành từ khoá (bỏ dấu phẩy, gạch chéo, ngoặc...), vd '4624, 4625, 4648' -> ['4624', '4625', '4648']."""
    return [t for t in re.split(r"[\s,;/|()'\"]+", (query or "").lower()) if len(t) > 2]


def tool_get_process_tree(query: str, all_events: list[dict]) -> str:
    """
    Tool 1: Truy vết lịch sử tiến trình cha -> tiến trình con (Event 4688 & 4104).
    Tự động giải mã Base64 nếu phát hiện lệnh PowerShell -EncodedCommand để giúp AI biết nội dung thật.
    """
    q = (query or "").strip().lower()
    proc_events = [e for e in all_events if e.get("event_id") in (4688, 4104, 7045, 4698)]
    if not proc_events:
        return "Observation [get_process_tree]: Không có sự kiện tạo tiến trình (4688) hoặc PowerShell (4104) nào trong phạm vi sự kiện."

    matched = []
    for e in proc_events:
        data = e.get("data", {})
        parent = data.get("ParentProcessName") or data.get("CallerProcessName") or "UnknownParent"
        child = data.get("NewProcessName") or data.get("ProcessName") or data.get("ServiceName") or "PowerShell/Script"
        cmd = data.get("CommandLine") or data.get("ScriptBlockText") or data.get("ImagePath") or ""
        user = data.get("SubjectUserName") or data.get("TargetUserName") or "-"
        blob = f"{parent} {child} {cmd} {user} {e.get('event_ref', '')} {e.get('event_id', '')}".lower()
        if not q or q in blob or any(tok in blob for tok in _tokens(q)):
            # Tự động giải mã Base64 nếu có -enc / -EncodedCommand
            decoded_note = ""
            b64_match = re.search(r"(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{16,})", cmd, re.IGNORECASE)
            if b64_match:
                try:
                    raw_bytes = base64.b64decode(b64_match.group(1))
                    decoded_str = raw_bytes.decode("utf-16le", errors="ignore").strip()
                    if not decoded_str or not any(c.isalpha() for c in decoded_str):
                        decoded_str = raw_bytes.decode("utf-8", errors="ignore").strip()
                    decoded_note = f" | [GIẢI MÃ BASE64]: {decoded_str[:160]}"
                except Exception:
                    pass
            short_cmd = cmd.replace("\n", " ").replace("\r", " ")[:180]
            matched.append(
                f"- {e.get('event_ref')} ({e.get('time_created', '')}) [ID {e.get('event_id')}]: "
                f"User='{user}' | Cha='{parent.split(chr(92))[-1]}' -> Con='{child.split(chr(92))[-1]}' | "
                f"Cmd='{short_cmd}'{decoded_note}"
            )

    if not matched:
        # Nếu query cụ thể không khớp thì trả về tối đa 8 tiến trình tiêu biểu nhất trong lô
        return tool_get_process_tree("", proc_events[:8])

    summary = f"Observation [get_process_tree(query='{query}')] — Tìm thấy {len(matched)} sự kiện tiến trình:\n"
    return summary + "\n".join(matched[:10])


def tool_get_logon_history(query: str, all_events: list[dict]) -> str:
    """
    Tool 2: Tra cứu lịch sử đăng nhập thành công (4624), thất bại (4625), tường minh (4648)
    và liệt kê nhóm/đặc quyền (4672, 4798, 4799) của tài khoản hoặc địa chỉ IP.
    """
    q = (query or "").strip().lower()
    logon_events = [e for e in all_events if e.get("event_id") in (4624, 4625, 4648, 4672, 4720, 4728, 4732, 4798, 4799)]
    if not logon_events:
        return "Observation [get_logon_history]: Không có sự kiện đăng nhập (4624/4625/4648) nào trong phạm vi sự kiện."

    count_4624 = sum(1 for e in logon_events if e.get("event_id") == 4624)
    count_4625 = sum(1 for e in logon_events if e.get("event_id") == 4625)
    count_4648 = sum(1 for e in logon_events if e.get("event_id") == 4648)

    users: dict[str, dict[str, int]] = {}
    ips: set[str] = set()
    details = []

    for e in logon_events:
        eid = e.get("event_id")
        data = e.get("data", {})
        user = data.get("TargetUserName") or data.get("SubjectUserName") or "UnknownUser"
        ip = data.get("IpAddress") or "-"
        ltype = data.get("LogonType") or "-"
        proc = (data.get("ProcessName") or data.get("CallerProcessName") or "-").split("\\")[-1]

        if ip not in ("-", "", "::1", "127.0.0.1"):
            ips.add(ip)

        u_stat = users.setdefault(user, {"4624_ok": 0, "4625_fail": 0, "4648_explicit": 0, "other": 0})
        if eid == 4624:
            u_stat["4624_ok"] += 1
        elif eid == 4625:
            u_stat["4625_fail"] += 1
        elif eid == 4648:
            u_stat["4648_explicit"] += 1
        else:
            u_stat["other"] += 1

        blob = f"{user} {ip} {proc} {eid}".lower()
        if not q or q in blob or any(tok in blob for tok in _tokens(q)):
            details.append(
                f"- {e.get('event_ref')} [ID {eid}]: User='{user}' | LogonType={ltype} | IP={ip} | Process={proc}"
            )

    user_summary = "; ".join(
        f"{u} (OK:{st['4624_ok']}, Fail:{st['4625_fail']}, Explicit:{st['4648_explicit']})"
        for u, st in list(users.items())[:6]
    )
    header = (
        f"Observation [get_logon_history(query='{query}')]:\n"
        f"  • Tổng quan phiên: 4624 (Thành công) = {count_4624} | 4625 (Thất bại) = {count_4625} | 4648 (RunAs/Explicit) = {count_4648}\n"
        f"  • Thống kê theo tài khoản: {user_summary}\n"
        f"  • Các IP ngoại vi ghi nhận: {', '.join(ips) if ips else 'Không có (Chỉ Localhost / Nội bộ)'}\n"
    )
    return header + "\n".join(details[:8])


def tool_lookup_mitre_technique(query: str) -> str:
    """
    Tool 3: Tra cứu từ điển kỹ thuật MITRE ATT&CK và hướng dẫn phân biệt Báo động giả (False Positive).
    """
    q = (query or "").strip().lower()
    matches = []
    for tech_id, info in MITRE_KNOWLEDGE_BASE.items():
        blob = f"{tech_id} {info['name']} {info['event_ids']} {info['true_positive']} {info['false_positive']}".lower()
        if not q or tech_id.lower() in q or any(w in blob for w in q.split() if len(w) > 2):
            matches.append(
                f"  • [{tech_id}] {info['name']} (Event ID: {info['event_ids']})\n"
                f"    - Tiêu chí TẤN CÔNG (nhóm soạn): {info['true_positive']}\n"
                f"    - Tiêu chí BÌNH THƯỜNG (nhóm soạn): {info['false_positive']}"
            )

    if not matches:
        return (f"Observation [lookup_mitre_technique(query='{query}')]: không có kỹ thuật nào khớp trong bộ tra cứu "
                f"cục bộ ({', '.join(MITRE_KNOWLEDGE_BASE)}).")

    return f"Observation [lookup_mitre_technique(query='{query}')]:\n" + "\n".join(matches[:3])


# ==============================================================================
# SCHEMA VÀ VÒNG LẶP REACT THẬT: THOUGHT -> ACTION -> OBSERVATION -> ... -> FINAL
# ==============================================================================
TOOL_NAMES = ("get_process_tree", "get_logon_history", "lookup_mitre_technique")
REACT_MAX_STEPS = int(os.getenv("REACT_MAX_STEPS", "3"))
# Giữ model trong VRAM giữa các lượt của CÙNG một cuộc điều tra (nhiều lượt liên tiếp); analyze_batch vẫn nhả model.
REACT_KEEP_ALIVE = os.getenv("REACT_KEEP_ALIVE", "1m")


# Mô hình 3B có lúc viết thought không dừng, chạm num_predict và JSON bị cắt (đo 27/12: 5/25 cuộc điều tra hỏng vì vậy).
# Ollama áp maxLength của schema khi sinh, nên thought dừng trước khi hết token.
MAX_THOUGHT_CHARS = 600


class ReActStep(BaseModel):
    """Một lượt ReAct: suy nghĩ rồi chọn MỘT hành động (gọi 1 công cụ, hoặc 'final' để kết luận)."""
    model_config = ConfigDict(extra="forbid")
    thought: str = Field(min_length=1, max_length=MAX_THOUGHT_CHARS, description="Điều gì còn nghi vấn và vì sao chọn hành động này")
    action: Literal["get_process_tree", "get_logon_history", "lookup_mitre_technique", "final"] = Field(
        description="Tên công cụ cần gọi, hoặc 'final' khi đã đủ bằng chứng để kết luận"
    )
    query: str = Field(description="Tham số cho công cụ (tên tiến trình, user, IP, mã MITRE); để trống nếu 'final'")
    keep_alert: bool = Field(description="Chỉ dùng khi action='final': True nếu là tấn công thật")
    malicious_event_refs: list[str] = Field(max_length=30, description="Chỉ dùng khi 'final': event_ref độc hại")
    detected_stages: list[str] = Field(max_length=6, description="Chỉ dùng khi 'final': giai đoạn / mã MITRE")
    final_reason: str = Field(max_length=MAX_THOUGHT_CHARS, description="Chỉ dùng khi 'final': kết luận 1-2 câu tiếng Việt")


class ReActFinalDecision(BaseModel):
    """Lượt cuối bắt buộc kết luận (đã dùng hết số lần gọi công cụ)."""
    model_config = ConfigDict(extra="forbid")
    thought: str = Field(min_length=1, max_length=MAX_THOUGHT_CHARS, description="Suy luận sau khi đối chiếu các quan sát")
    keep_alert: bool = Field(description="True nếu xác nhận tấn công thật; False nếu là hoạt động bình thường")
    malicious_event_refs: list[str] = Field(max_length=30, description="event_ref thực sự độc hại ([] nếu False)")
    detected_stages: list[str] = Field(max_length=6, description="Giai đoạn tấn công / mã MITRE ([] nếu False)")
    final_reason: str = Field(min_length=1, max_length=MAX_THOUGHT_CHARS, description="Kết luận điều tra ngắn gọn 1-2 câu bằng tiếng Việt")


def execute_tool_call(tool_name: str, query: str, all_events: list[dict]) -> str:
    """Thực thi công cụ do ReAct Agent yêu cầu và trả về Observation."""
    query = clean_query(query)
    if tool_name == "get_process_tree":
        return tool_get_process_tree(query, all_events)
    if tool_name == "get_logon_history":
        return tool_get_logon_history(query, all_events)
    if tool_name == "lookup_mitre_technique":
        return tool_lookup_mitre_technique(query)
    return f"Observation: Công cụ '{tool_name}' không tồn tại."


def _ask(ollama_url: str, model: str, messages: list[dict], schema_model: type[BaseModel]) -> BaseModel:
    """Một lượt hỏi mô hình. Lỗi mạng / JSON sai -> ném lỗi (người gọi ghi lại), KHÔNG tự đoán thay mô hình."""
    resp = requests.post(
        ollama_url,
        json={
            "model": model,
            "messages": messages,
            "format": schema_model.model_json_schema(),
            "stream": False,
            "keep_alive": REACT_KEEP_ALIVE,
            "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 1024},
        },
        timeout=(10, 300),
    )
    resp.raise_for_status()
    content = resp.json().get("message", {}).get("content") or ""
    try:
        return schema_model.model_validate_json(content)
    except Exception as exc:  # pydantic.ValidationError là ValueError
        raise ValueError(f"ReAct: mô hình trả JSON không hợp lệ: {content[:120]!r}") from exc


def run_react_investigation(
    batch: list[dict],
    initial_verdict: dict,
    model: str,
    ollama_url: str,
    context_events: list[dict] | None = None,
    max_steps: int | None = None,
) -> tuple[bool, str, list[dict]]:
    """
    Vòng lặp ReAct cho một lô vòng 1 kết luận ALERT hoặc UNKNOWN: mỗi lượt mô hình chọn MỘT công cụ, kết quả công cụ
    (Observation) được đưa lại vào hội thoại cho lượt sau; dừng khi mô hình chọn 'final' hoặc hết max_steps lần gọi
    công cụ (lượt cuối dùng schema chỉ cho phép kết luận). Công cụ tra trong context_events = toàn bộ sự kiện của cửa
    sổ đang phân tích (khi bật EVENT_WINDOW_SECONDS, gồm cả các sự kiện gần đây của cùng máy trong EventStore).
    Trả về (keep_alert, lý do, trace): True = mô hình xác nhận VÀ chỉ ra event_ref có thật trong lô; False = mô hình
    thấy hoạt động bình thường; None = mô hình nói tấn công nhưng không chỉ ra được event_ref nào của lô.
    """
    max_steps = REACT_MAX_STEPS if max_steps is None else max_steps
    all_events = context_events or batch
    cited_refs = set(initial_verdict.get("evidence_refs", []))
    cited_events = [e for e in batch if e.get("event_ref") in cited_refs] or batch[:12]
    first = initial_verdict.get("label", "ALERT")
    stages_str = ", ".join(initial_verdict.get("detected_stages", [])) or "chưa rõ kỹ thuật"
    situation = ("vòng quét sơ bộ nghi đây là TẤN CÔNG (ALERT)" if first == "ALERT"
                 else "vòng quét sơ bộ CHƯA kết luận được (UNKNOWN)")

    system = (
        "Bạn là AI SOC Agent điều tra theo cơ chế ReAct (Reasoning + Acting). "
        f"Với lô log dưới đây, {situation}. Hãy tự điều tra trước khi kết luận.\n"
        "Mỗi lượt: viết thought rồi chọn MỘT action:\n"
        "- get_process_tree(query): tiến trình cha -> con, dòng lệnh đầy đủ, tự giải mã Base64 (-EncodedCommand).\n"
        "- get_logon_history(query): số lần 4624 / 4625 / 4648 và IP theo user hoặc IP trong cửa sổ đang phân tích.\n"
        "- lookup_mitre_technique(query): mô tả kỹ thuật MITRE ATT&CK và tiêu chí phân biệt tấn công / bình thường.\n"
        "- final: khi đã đủ bằng chứng; điền keep_alert, malicious_event_refs, detected_stages, final_reason.\n"
        f"Được gọi công cụ tối đa {max_steps} lần. Kết quả mỗi công cụ (Observation) sẽ được gửi lại cho bạn.\n"
        "query CHỈ ghi giá trị cần tìm: tên tiến trình (powershell.exe), tên user, địa chỉ IP, mã sự kiện (4625) hoặc mã "
        "MITRE (T1059.001); KHÔNG ghi tên công cụ hay dấu ngoặc. Không gọi lại đúng công cụ với cùng query.\n"
        "QUY TẮC KẾT LUẬN: keep_alert = true KHI VÀ CHỈ KHI quan sát xác nhận hành vi tấn công: công cụ tấn công "
        "(mimikatz, procdump lsass), tải / chạy mã từ xa (IEX, DownloadString, certutil / bitsadmin http), dò mật khẩu "
        ">= 3 lần 4625, tạo user kèm thêm vào Administrators, xoá nhật ký, tắt Defender, persistence chạy file lạ, "
        "trinh sát bằng net / whoami. keep_alert = false nếu quan sát cho thấy hoạt động hợp lệ. malicious_event_refs "
        "chỉ được là event_ref có trong lô; không bịa sự kiện, lệnh, IP không có trong log."
    )
    user = (
        f"Nghi vấn ban đầu: [{stages_str}] — {initial_verdict.get('reason', '')}\n"
        f"Các event_ref của LÔ NÀY (malicious_event_refs chỉ được chọn trong danh sách này): "
        f"{', '.join(e.get('event_ref', '') for e in batch)}\n"
        f"Sự kiện cần xem trước:\n{json.dumps(cited_events[:12], ensure_ascii=False)}"
    )
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    trace: list[dict] = []
    tools_used = 0
    called: set[tuple[str, str]] = set()
    while True:
        if tools_used >= max_steps:
            decision = _ask(ollama_url, model, messages, ReActFinalDecision)
            break
        s = _ask(ollama_url, model, messages, ReActStep)
        if s.action == "final":
            decision = s
            break
        q = clean_query(s.query)
        duplicate = (s.action, q.lower()) in called
        called.add((s.action, q.lower()))
        if duplicate:  # đo thật 03/12: Qwen gọi y hệt một lệnh 3 lần -> không chạy lại, nhắc chọn việc khác
            obs = (f"Bạn đã gọi {s.action}('{q}') ở lượt trước, kết quả nằm ở trên. Hãy gọi công cụ khác hoặc tham số "
                   f"khác, hoặc chọn final.")
        else:
            obs = execute_tool_call(s.action, q, all_events)
        tools_used += 1
        trace.append({"step": "Action -> Observation", "thought": s.thought, "tool": s.action, "query": q,
                      "observation": obs, "duplicate": duplicate})
        messages.append({"role": "assistant", "content": s.model_dump_json()})
        messages.append({"role": "user", "content": f"Observation:\n{obs}\n\nTiếp tục: chọn hành động tiếp theo."})

    valid_refs = {e.get("event_ref") for e in batch}
    confirmed = [r for r in decision.malicious_event_refs if r in valid_refs]
    # Mô hình nói "tấn công" nhưng không chỉ ra event_ref nào của LÔ này (vd ref của lô khác thấy qua công cụ):
    # không kết luận được (None) -> người gọi giữ nguyên nhãn vòng 1, KHÔNG coi là đã gỡ báo động.
    keep = (True if confirmed else None) if decision.keep_alert else False
    tools_str = ", ".join(f"{t['tool']}('{t['query']}')" for t in trace) or "không gọi công cụ"
    reason = f"[ReAct {tools_used} công cụ: {tools_str}] {decision.final_reason}"
    trace.append({"step": "Final Verdict", "thought": decision.thought, "keep_alert": keep,
                  "malicious_event_refs": confirmed, "detected_stages": list(decision.detected_stages),
                  "final_reason": reason, "tools_used": tools_used})
    return keep, reason, trace
