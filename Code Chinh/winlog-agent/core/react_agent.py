"""
ReAct Agent (Reasoning + Acting) cho hệ thống WinLog AI SOC.

Thay vì mô hình ngôn ngữ nhỏ (Qwen 2.5 / LLaMA 3.2) chỉ đọc log và phân loại 1 lượt (Single-pass),
khi phát hiện dấu hiệu nghi vấn, Agent vận hành theo vòng lặp ReAct:
  1. Thought (Suy nghĩ): Phân tích điểm nghi vấn trong lô log và quyết định cần kiểm tra thêm ngữ cảnh gì.
  2. Action (Gọi Tool): Chọn 1 đến 3 công cụ tra cứu ngữ cảnh nội bộ:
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
}


# ==============================================================================
# 3 CÔNG CỤ ĐIỀU TRA NGỮ CẢNH CỦA REACT AGENT (CONTEXT INVESTIGATION TOOLS)
# ==============================================================================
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
        blob = f"{parent} {child} {cmd} {user} {e.get('event_ref', '')}".lower()
        if not q or q in blob or any(tok in blob for tok in q.split() if len(tok) > 2):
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
        if not q or q in blob:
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
                f"    - Dấu hiệu TẤN CÔNG THẬT: {info['true_positive']}\n"
                f"    - Dấu hiệu BÌNH THƯỜNG (Tránh báo giả): {info['false_positive']}"
            )

    if not matches:
        # Trả về 3 kỹ thuật phổ biến nhất nếu từ khóa chung chung
        for tid in ("T1059.001", "T1003", "T1110"):
            info = MITRE_KNOWLEDGE_BASE[tid]
            matches.append(
                f"  • [{tid}] {info['name']}:\n"
                f"    - Tấn công thật: {info['true_positive']}\n"
                f"    - Bình thường (Tránh báo giả): {info['false_positive']}"
            )

    return f"Observation [lookup_mitre_technique(query='{query}')]:\n" + "\n".join(matches[:3])


# ==============================================================================
# SCHEMA VÀ VÒNG LẶP SUY LUẬN REACT (THOUGHT -> ACTION -> OBSERVATION -> VERDICT)
# ==============================================================================
class ReActToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_name: Literal["get_process_tree", "get_logon_history", "lookup_mitre_technique"] = Field(
        description="Tên công cụ cần gọi để xác minh ngữ cảnh"
    )
    query: str = Field(
        description="Tham số truy vấn (ví dụ: tên tiến trình 'powershell.exe', tên user, hoặc mã MITRE 'T1059.001')"
    )


class ReActPlan(BaseModel):
    """Bước 1 của ReAct: AI suy nghĩ (Thought) và chọn công cụ điều tra (Action)."""
    model_config = ConfigDict(extra="forbid")
    thought: str = Field(
        min_length=1,
        description="Suy nghĩ của Agent: Điểm nào trong lô log đang gây nghi ngờ và tại sao cần gọi công cụ để kiểm tra thêm?",
    )
    actions: list[ReActToolCall] = Field(
        min_length=1,
        max_length=3,
        description="Danh sách 1-3 công cụ cần gọi để tra cứu ngữ cảnh trước khi kết luận",
    )


class ReActFinalDecision(BaseModel):
    """Bước 2 của ReAct: Sau khi đọc Observation từ các Tool, AI đưa ra kết luận cuối cùng."""
    model_config = ConfigDict(extra="forbid")
    thought_after_observation: str = Field(
        min_length=1,
        description="Suy luận của Agent sau khi đối chiếu kết quả từ các công cụ (Observation)",
    )
    keep_alert: bool = Field(
        description="True nếu xác nhận có hành vi tấn công thật sự; False nếu là hoạt động hệ thống/người dùng bình thường (báo động giả)"
    )
    malicious_event_refs: list[str] = Field(
        max_length=30,
        description="Danh sách mã event_ref thực sự độc hại (để trống [] nếu keep_alert=False)",
    )
    final_reason: str = Field(
        min_length=1,
        description="Kết luận điều tra ngắn gọn 1-2 câu bằng tiếng Việt",
    )


def execute_tool_call(tool_name: str, query: str, all_events: list[dict]) -> str:
    """Thực thi công cụ do ReAct Agent yêu cầu và trả về Observation."""
    if tool_name == "get_process_tree":
        return tool_get_process_tree(query, all_events)
    if tool_name == "get_logon_history":
        return tool_get_logon_history(query, all_events)
    if tool_name == "lookup_mitre_technique":
        return tool_lookup_mitre_technique(query)
    return f"Observation: Công cụ '{tool_name}' không tồn tại."


def run_react_investigation(
    batch: list[dict],
    initial_verdict: dict,
    model: str,
    ollama_url: str,
    context_events: list[dict] | None = None,
) -> tuple[bool, str, list[dict]]:
    """
    Thực thi vòng lặp ReAct (Thought -> Action -> Observation -> Final Verdict) để điều tra lô nghi vấn.
    Trả về: (keep_alert: bool, final_reason: str, react_trace: list[dict])
    """
    all_events = context_events or batch
    cited_refs = set(initial_verdict.get("evidence_refs", []))
    cited_events = [e for e in batch if e.get("event_ref") in cited_refs] or batch[:10]
    stages_str = ", ".join(initial_verdict.get("detected_stages", [])) or "Chưa rõ kỹ thuật"
    init_reason = initial_verdict.get("reason", "")

    trace: list[dict] = []

    # --------------------------------------------------------------------------
    # BƯỚC 1: THOUGHT & ACTION SELECTION (AI suy nghĩ và gọi công cụ)
    # --------------------------------------------------------------------------
    plan_schema = ReActPlan.model_json_schema()
    step1_system = (
        "Bạn là AI SOC Agent hoạt động theo cơ chế ReAct (Reasoning + Acting).\n"
        "Ở vòng quét sơ bộ, lô log này bị nghi ngờ là ALERT. Trước khi đưa ra phán quyết cuối cùng, "
        "bạn PHẢI suy nghĩ (Thought) và gọi các công cụ (Actions) để kiểm tra ngữ cảnh nhằm tránh báo động giả.\n\n"
        "CÁC CÔNG CỤ HIỆN CÓ:\n"
        "1. get_process_tree(query): Truy vết tiến trình cha -> con, xem dòng lệnh đầy đủ và tự động giải mã Base64.\n"
        "2. get_logon_history(query): Kiểm tra tổng số lần đăng nhập đúng (4624) / sai (4625) / RunAs (4648) của User và IP.\n"
        "3. lookup_mitre_technique(query): Tra cứu tiêu chí phân biệt Tấn công thật vs Báo động giả theo chuẩn MITRE ATT&CK.\n\n"
        "Hãy trả về JSON theo đúng schema: " + json.dumps(plan_schema, ensure_ascii=False)
    )
    step1_user = (
        f"Nghi vấn ban đầu: [{stages_str}] — {init_reason}\n"
        f"Mã sự kiện nghi vấn: {', '.join(sorted(cited_refs))}\n"
        f"Tóm tắt sự kiện:\n{json.dumps(cited_events[:6], ensure_ascii=False)}"
    )

    try:
        resp1 = requests.post(
            ollama_url,
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": step1_system},
                    {"role": "user", "content": step1_user},
                ],
                "format": plan_schema,
                "stream": False,
                "keep_alive": "5m",
                "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 512},
            },
            timeout=(10, 300),
        )
        resp1.raise_for_status()
        plan = ReActPlan.model_validate_json(resp1.json().get("message", {}).get("content") or "{}")
    except Exception:
        # Dự phòng tự động chọn bộ 3 công cụ phù hợp với loại sự kiện trong lô
        eids = {e.get("event_id") for e in cited_events}
        default_actions = []
        if eids & {4688, 4104, 7045, 4698}:
            default_actions.append(ReActToolCall(tool_name="get_process_tree", query="powershell"))
        if eids & {4624, 4625, 4648, 4720, 4728, 4798, 4799}:
            default_actions.append(ReActToolCall(tool_name="get_logon_history", query=""))
        default_actions.append(ReActToolCall(tool_name="lookup_mitre_technique", query=stages_str))
        plan = ReActPlan(
            thought=f"Cần xác minh ngữ cảnh tiến trình, lịch sử đăng nhập và tiêu chí MITRE cho nghi vấn '{stages_str}'.",
            actions=default_actions[:3],
        )

    # Thực thi các Tool được Agent gọi để thu thập Observations
    observations: list[str] = []
    for act in plan.actions:
        obs_text = execute_tool_call(act.tool_name, act.query, all_events)
        observations.append(obs_text)
        trace.append({
            "step": "Action -> Observation",
            "thought": plan.thought,
            "tool": act.tool_name,
            "query": act.query,
            "observation": obs_text,
        })

    # Luôn đảm bảo có tra cứu MITRE và thống kê cơ bản nếu AI mới chỉ gọi 1 tool
    if not any(a.tool_name == "lookup_mitre_technique" for a in plan.actions):
        mitre_obs = tool_lookup_mitre_technique(stages_str)
        observations.append(mitre_obs)
        trace.append({
            "step": "Auto-Context",
            "thought": "Bổ sung tra cứu tiêu chí MITRE ATT&CK để đối chiếu báo động giả.",
            "tool": "lookup_mitre_technique",
            "query": stages_str,
            "observation": mitre_obs,
        })

    # --------------------------------------------------------------------------
    # BƯỚC 2: OBSERVATION -> FINAL VERDICT (Đánh giá bằng chứng sau khi có kết quả Tool)
    # --------------------------------------------------------------------------
    final_schema = ReActFinalDecision.model_json_schema()
    step2_system = (
        "Bạn là Chuyên gia Điều tra SOC Tier-3 vận hành theo cơ chế ReAct.\n"
        "Bạn vừa gọi các công cụ tra cứu ngữ cảnh (Process Tree, Logon History, MITRE Knowledge Base) và nhận được OBSERVATIONS dưới đây.\n\n"
        "QUY TẮC PHÁN QUYẾT CUỐI CÙNG:\n"
        "1. Đặt keep_alert = TRUE (Giữ cảnh báo ALERT) KHI VÀ CHỈ KHI kết quả công cụ xác nhận có hành vi tấn công thật sự: "
        "công cụ tấn công (mimikatz, procdump lsass), tải mã từ xa (IEX, DownloadString, certutil/bitsadmin http), "
        "dò mật khẩu >= 3 lần 4625, tạo user kèm thêm vào nhóm Administrators, xoá nhật ký (1102/wevtutil cl), tắt Defender, "
        "hoặc cài persistence chạy file độc hại.\n"
        "2. Đặt keep_alert = FALSE (Bác bỏ cảnh báo -> chuyển về NORMAL) nếu kết quả công cụ chỉ ra đây là hoạt động hợp lệ: "
        "đăng nhập thành công thông thường, mở ứng dụng văn phòng/trình duyệt/VS Code, lệnh chẩn đoán (ipconfig, ping, Get-Process), "
        "PowerShell khởi động các provider mặc định (Registry, Alias, FileSystem), tiến trình hệ thống TiWorker/svchost cập nhật file, "
        "hoặc tài khoản máy đọc Credential Manager hợp lệ.\n\n"
        "Trả về JSON theo đúng schema: " + json.dumps(final_schema, ensure_ascii=False)
    )
    obs_joined = "\n\n".join(observations)
    step2_user = (
        f"=== SUY NGHĨ BAN ĐẦU (THOUGHT) ===\n{plan.thought}\n\n"
        f"=== KẾT QUẢ TỪ CÔNG CỤ ĐIỀU TRA (OBSERVATIONS) ===\n{obs_joined}\n\n"
        f"=== CÁC SỰ KIỆN ĐƯỢC TRÍCH DẪN ===\n{json.dumps(cited_events, ensure_ascii=False)}"
    )

    resp2 = requests.post(
        ollama_url,
        json={
            "model": model,
            "messages": [
                {"role": "system", "content": step2_system},
                {"role": "user", "content": step2_user},
            ],
            "format": final_schema,
            "stream": False,
            "keep_alive": "5m",
            "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 512},
        },
        timeout=(10, 300),
    )
    resp2.raise_for_status()
    decision = ReActFinalDecision.model_validate_json(resp2.json().get("message", {}).get("content") or "{}")

    valid_refs = {e.get("event_ref") for e in batch}
    confirmed_refs = [r for r in decision.malicious_event_refs if r in valid_refs]
    keep = bool(decision.keep_alert and confirmed_refs)

    tools_used_str = ", ".join(f"{t['tool']}('{t['query']}')" for t in trace)
    formatted_reason = f"[ReAct Tools: {tools_used_str}] {decision.final_reason}"

    trace.append({
        "step": "Final Verdict",
        "thought_after_observation": decision.thought_after_observation,
        "keep_alert": keep,
        "malicious_event_refs": confirmed_refs,
        "final_reason": formatted_reason,
    })

    return keep, formatted_reason, trace
