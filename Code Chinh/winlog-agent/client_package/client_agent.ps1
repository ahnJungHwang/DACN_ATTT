[CmdletBinding()]
param(
    [string]$ServerUrl = "https://192.168.147.1:8443/ingest",   # run_client.bat truyen vao; moi may lab co the khac
    [int]$IntervalSeconds = 5,
    [string]$Model = "qwen",
    [string]$LogFile = "$PSScriptRoot\client_agent.log",
    [string]$PidFile = "$PSScriptRoot\client_agent.pid",
    [string]$ApiKey = "",           # = API_TOKEN trong .env cua server (header X-Api-Key)
    [string]$CertThumbprint = ""    # thumbprint SHA1 cua cert.pem server; rong = tin moi chung chi (khong an toan)
)

# 1. Dam bao tham so luon hop le
if (-not $IntervalSeconds -or $IntervalSeconds -le 0) {
    $IntervalSeconds = 5
}
if (-not $ServerUrl) {
    $ServerUrl = "https://192.168.147.1:8443/ingest"
}

# 2. Chung chi tu ky: chi chap nhan dung chung chi cua server (so thumbprint) -> may la gia lam server bi tu choi
# (CertificatePolicy thuan C#, khong dung ScriptBlock {$true} vi se loi 'There is no Runspace available' tren thread worker)
if (-not ([System.Management.Automation.PSTypeName]'PinnedCertPolicy').Type) {
    Add-Type @"
        using System;
        using System.Net;
        using System.Security.Cryptography.X509Certificates;
        public class PinnedCertPolicy : ICertificatePolicy {
            public static string Thumbprint = "";
            public bool CheckValidationResult(
                ServicePoint srvPoint, X509Certificate certificate,
                WebRequest request, int problem) {
                return Thumbprint == "" || string.Equals(certificate.GetCertHashString(), Thumbprint, StringComparison.OrdinalIgnoreCase);
            }
        }
"@
}
[PinnedCertPolicy]::Thumbprint = ($CertThumbprint -replace '[^0-9A-Fa-f]', '')
if (-not [PinnedCertPolicy]::Thumbprint) {
    Write-Host "[!] Chua dat CertThumbprint: Agent tin MOI chung chi HTTPS (may khac co the gia lam Server)." -ForegroundColor Yellow
}
[System.Net.ServicePointManager]::CertificatePolicy = New-Object PinnedCertPolicy
$authHeaders = @{ "X-Api-Key" = $ApiKey }
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls11 -bor [System.Net.SecurityProtocolType]::Tls

# 3. Lay thong tin Hostname va IP Client
$hostname = $env:COMPUTERNAME
$clientIp = "127.0.0.1"
try {
    $ips = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) | 
           Where-Object { $_.AddressFamily -eq 'InterNetwork' -and $_.IPAddressToString -notlike "127.*" -and $_.IPAddressToString -notlike "169.254*" }
    if ($ips -and $ips.Count -gt 0) {
        $clientIp = $ips[0].IPAddressToString
    }
} catch {
    $clientIp = "127.0.0.1"
}

# 4. Kiem tra quyen Administrator
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# 4b. Ghi PID ra file de bat\stop_client.bat biet tien trinh nao can tat
#     (bat\run_client.bat dat file nay o thu muc goc winlog-agent; tu xoa khi Agent thoat binh thuong / Ctrl+C)
try { Set-Content -LiteralPath $PidFile -Value $PID -Encoding ASCII -ErrorAction Stop } catch {}

# 5. Ham ghi log ra file
function Write-AgentLog {
    param([string]$Message)
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $logLine = "[$ts] $Message"
    if ($LogFile) {
        try {
            Add-Content -Path $LogFile -Value $logLine -Encoding UTF8 -ErrorAction SilentlyContinue
        } catch {}
    }
}

# 6. Tat QuickEdit Mode cua cua so console.
# Neu khong tat: chi can bam chuot vao cua so la tieu de doi thanh "Select ..." va
# TOAN BO script bi tam dung (khong quet log, khong gui len Server).
try {
    if (-not ([System.Management.Automation.PSTypeName]'WinLogConsoleMode').Type) {
        Add-Type @"
            using System;
            using System.Runtime.InteropServices;
            public static class WinLogConsoleMode {
                [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetStdHandle(int nStdHandle);
                [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetConsoleMode(IntPtr h, out uint mode);
                [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetConsoleMode(IntPtr h, uint mode);
                public static bool DisableQuickEdit() {
                    IntPtr h = GetStdHandle(-10);           // STD_INPUT_HANDLE
                    uint mode;
                    if (!GetConsoleMode(h, out mode)) return false;
                    mode &= ~0x0040u;                       // ENABLE_QUICK_EDIT_MODE
                    mode |= 0x0080u;                        // ENABLE_EXTENDED_FLAGS
                    return SetConsoleMode(h, mode);
                }
            }
"@
    }
    [void][WinLogConsoleMode]::DisableQuickEdit()
} catch {}

# 7. Ham gui heartbeat (payload rong) -> Server ghi nhan Agent "Active" tren Dashboard
# Loi gui -> chuoi de doc; 401 = Server bat API_TOKEN ma Agent gui thieu/sai -> chi ro cach sua
function Format-SendError($err) {
    $code = $null
    try { $code = [int]$err.Exception.Response.StatusCode } catch {}
    if ($code -eq 401) {
        if ($ApiKey) { return "401 SAI API_TOKEN: gia tri 'set API_TOKEN=' trong run_client.bat khong khop API_TOKEN trong .env cua Server." }
        return "401 THIEU API_TOKEN: Server da bat API_TOKEN -> dien 'set API_TOKEN=<gia tri trong .env cua Server>' vao run_client.bat."
    }
    return $err.Exception.Message
}

function Send-Heartbeat {
    $hb = @{
        client_id      = $clientIp
        hostname       = $hostname
        security_xml   = '<Events></Events>'
        powershell_xml = '<Events></Events>'
        model          = $Model
    } | ConvertTo-Json
    try {
        $null = Invoke-RestMethod -Uri $ServerUrl -Method POST -Headers $authHeaders -ContentType "application/json; charset=utf-8" -Body $hb -TimeoutSec 10
        return $true
    } catch {
        $script:lastError = Format-SendError $_
        return $false
    }
}

# Giao dien Banner ban dau
Clear-Host
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "      WINLOG CLIENT AGENT - HE THONG THU THAP LOG VE AI SOC         " -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "  * Target AI Server : $ServerUrl" -ForegroundColor White
Write-Host "  * May Client       : $hostname ($clientIp)" -ForegroundColor White
Write-Host "  * Chu ky kiem tra  : ${IntervalSeconds}s / lan" -ForegroundColor White
Write-Host "  * Quyen Admin      : $(if ($isAdmin) { 'CO (Doc day du Security + PowerShell Log)' } else { 'KHONG (Chi doc PowerShell Log)' })" -ForegroundColor $(if ($isAdmin) { 'Green' } else { 'Red' })
Write-Host "====================================================================" -ForegroundColor Cyan

# Canh bao quyen Admin
if (-not $isAdmin) {
    Write-Host "[!] CANH BAO: Ban dang mo Agent bang user thuong (khong co quyen Admin)!" -ForegroundColor Yellow
    Write-Host "    -> KHONG DOC DUOC Security Log (Event 4624, 4625, 4688)." -ForegroundColor Yellow
    Write-Host "    -> De test Brute-force hoac Backdoor: Hay chuot phai run_client.bat -> 'Run as administrator'!" -ForegroundColor Yellow
    Write-Host ""
}

# Kiem tra ket noi Server qua /health
Write-Host "[*] Dang kiem tra ket noi toi AI Server..." -ForegroundColor Yellow
$healthUrl = $ServerUrl -replace '/ingest$', '/health'
$serverOnline = $false
try {
    $healthResp = Invoke-RestMethod -Uri $healthUrl -Method GET -TimeoutSec 6
    Write-Host "  [OK] Ket noi AI Server THANH CONG! Status: $($healthResp.status), Model: $($healthResp.models -join ', ')" -ForegroundColor Green
    $serverOnline = $true
} catch {
    Write-Host "  [ERROR] KHONG THE KET NOI TOI AI SERVER ($healthUrl)!" -ForegroundColor Red
    Write-Host "      Loi: $($_.Exception.Message)" -ForegroundColor Red
    # Chan doan: mang/firewall (TCP) hay loi HTTP/SSL
    try {
        $u = [Uri]$ServerUrl
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($u.Host, $u.Port, $null, $null)
        $tcpOk = $ar.AsyncWaitHandle.WaitOne(3000) -and $tcp.Connected
        $tcp.Close()
        if ($tcpOk) {
            Write-Host "      -> TCP toi $($u.Host):$($u.Port) THONG. Loi nam o HTTP/HTTPS: kiem tra Server co dang chay bang run_server_https.bat (https, port $($u.Port)) khong." -ForegroundColor Yellow
        } else {
            Write-Host "      -> TCP toi $($u.Host):$($u.Port) KHONG THONG. Server chua chay, sai IP, hoac Firewall tren Server dang chan port $($u.Port)." -ForegroundColor Yellow
        }
    } catch {}
    Write-Host "      -> Agent van tiep tuc chay va tu dong ket noi lai khi Server san sang." -ForegroundColor Yellow
}
Write-Host "--------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "[+] Agent bat dau giam sat Event Log theo thoi gian thuc...`n" -ForegroundColor Cyan

Write-AgentLog "Client Agent khoi dong. Host: $hostname ($clientIp), Server: $ServerUrl, Admin: $isAdmin, ServerOnline: $serverOnline"

$lastSeenTime = (Get-Date).AddSeconds(-15)
$lastSecRecord = [long]0
$lastPsRecord = [long]0
$lastSysRecord = [long]0

# Ma su kien thu thap
#  Security: 4624/4625/4648 dang nhap, 4688 tao tien trinh, 1102 xoa nhat ky,
#            4720 tao / 4722 bat tai khoan, 4728/4732/4756 them vao nhom global/local/universal,
#            4698 tao scheduled task
#  System  : 7045 cai service moi, 104 xoa nhat ky System
$SecurityIds = 4624, 4625, 4648, 4688, 1102, 4720, 4722, 4728, 4732, 4756, 4698
$SystemIds = 7045, 104

$cycleCount = 0
$lastHeartbeat = [DateTime]::MinValue
$HeartbeatSeconds = 30
$MaxBacklogMinutes = 10      # Server mat ket noi lau -> chi giu lai log 10 phut gan nhat

# Vong lap giam sat (try/finally: xoa client_agent.pid khi Agent dung)
try {
while ($true) {
    $cycleCount++
    try {
        $secEvents = @()
        $psEvents = @()
        $sysEvents = @()

        # 0. Log bi xoa (1102 / 104) -> Windows co the danh so RecordId lai tu dau.
        #    Neu RecordId moi nhat < moc da gui thi dat lai moc, neu khong se bo sot chinh su kien xoa log.
        foreach ($chk in @(@{ Log = 'Security'; Var = 'lastSecRecord'; Need = $isAdmin },
                           @{ Log = 'System';   Var = 'lastSysRecord'; Need = $true })) {
            if (-not $chk.Need) { continue }
            $mark = Get-Variable -Name $chk.Var -ValueOnly
            if ($mark -gt 0) {
                $newest = Get-WinEvent -LogName $chk.Log -MaxEvents 1 -ErrorAction SilentlyContinue
                if ($newest -and $newest.RecordId -lt $mark) {
                    Set-Variable -Name $chk.Var -Value ([long]0)
                    Write-Host "[$((Get-Date).ToString('HH:mm:ss'))] [!] $($chk.Log) log vua bi XOA/RESET (RecordId $($newest.RecordId) < $mark) -> dat lai moc doc log." -ForegroundColor Magenta
                    Write-AgentLog -Message "[WARN] $($chk.Log) log bi xoa/reset: RecordId $($newest.RecordId) < $mark -> dat lai moc."
                }
            }
        }

        # 1. Quet Security Log neu co quyen Admin
        if ($isAdmin) {
            try {
                $secFilter = @{
                    LogName   = 'Security'
                    Id        = $SecurityIds
                    StartTime = $lastSeenTime
                }
                # Loc theo RecordId de khong gui lai su kien da gui (StartTime khong du chinh xac)
                $secEvents = @(Get-WinEvent -FilterHashtable $secFilter -ErrorAction SilentlyContinue |
                               Where-Object { $_.RecordId -gt $lastSecRecord })
            } catch {}
        }

        # 2. Quet PowerShell Log (4104)
        try {
            $psFilter = @{
                LogName   = 'Microsoft-Windows-PowerShell/Operational'
                Id        = 4104
                StartTime = $lastSeenTime
            }
            $psEvents = @(Get-WinEvent -FilterHashtable $psFilter -ErrorAction SilentlyContinue |
                          Where-Object { $_.RecordId -gt $lastPsRecord })
        } catch {}

        # 3. Quet System Log (7045 cai service, 104 xoa nhat ky) - doc duoc ca khi khong co quyen Admin
        try {
            $sysFilter = @{
                LogName   = 'System'
                Id        = $SystemIds
                StartTime = $lastSeenTime
            }
            $sysEvents = @(Get-WinEvent -FilterHashtable $sysFilter -ErrorAction SilentlyContinue |
                           Where-Object { $_.RecordId -gt $lastSysRecord })
        } catch {}

        $totalNew = $secEvents.Count + $psEvents.Count + $sysEvents.Count
        $nowStr = (Get-Date).ToString("HH:mm:ss")

        if ($totalNew -gt 0) {
            # CO SU KIEN MOI -> GUI SANG SERVER VA CHO SERVER XAC NHAN
            Write-Host "====================================================================" -ForegroundColor Yellow
            Write-Host "[$nowStr] [CLIENT -> SERVER] Phat hien $totalNew su kien moi!" -ForegroundColor Yellow
            
            if ($secEvents.Count -gt 0) {
                $secSummary = ($secEvents | Group-Object Id | ForEach-Object { "Event $($_.Name): $($_.Count) lan" }) -join ", "
                Write-Host "  * Security Log   : $($secEvents.Count) su kien ($secSummary)" -ForegroundColor White
            }
            if ($psEvents.Count -gt 0) {
                Write-Host "  * PowerShell Log : $($psEvents.Count) su kien (ScriptBlock 4104)" -ForegroundColor White
            }
            if ($sysEvents.Count -gt 0) {
                $sysSummary = ($sysEvents | Group-Object Id | ForEach-Object { "Event $($_.Name): $($_.Count) lan" }) -join ", "
                Write-Host "  * System Log     : $($sysEvents.Count) su kien ($sysSummary)" -ForegroundColor White
            }

            Write-Host "  -> Dang truyen $totalNew su kien sang AI Server ($ServerUrl)..." -ForegroundColor Cyan

            # Chuyen sang XML
            if ($secEvents.Count -gt 0) {
                $secXml = '<Events>' + (($secEvents | ForEach-Object { $_.ToXml() }) -join '') + '</Events>'
            } else {
                $secXml = '<Events></Events>'
            }

            if ($psEvents.Count -gt 0) {
                $psXml = '<Events>' + (($psEvents | ForEach-Object { $_.ToXml() }) -join '') + '</Events>'
            } else {
                $psXml = '<Events></Events>'
            }

            if ($sysEvents.Count -gt 0) {
                $sysXml = '<Events>' + (($sysEvents | ForEach-Object { $_.ToXml() }) -join '') + '</Events>'
            } else {
                $sysXml = '<Events></Events>'
            }

            # Tinh moc moi (thoi gian + RecordId lon nhat tung log) - CHI ap dung sau khi Server xac nhan da nhan
            # (gui loi thi lan sau gui lai, khong bi mat log)
            $maxTime = $lastSeenTime
            $newSecRecord = $lastSecRecord; $newPsRecord = $lastPsRecord; $newSysRecord = $lastSysRecord
            foreach ($e in $secEvents) {
                if ($e.TimeCreated -gt $maxTime) { $maxTime = $e.TimeCreated }
                if ($e.RecordId -gt $newSecRecord) { $newSecRecord = $e.RecordId }
            }
            foreach ($e in $psEvents) {
                if ($e.TimeCreated -gt $maxTime) { $maxTime = $e.TimeCreated }
                if ($e.RecordId -gt $newPsRecord) { $newPsRecord = $e.RecordId }
            }
            foreach ($e in $sysEvents) {
                if ($e.TimeCreated -gt $maxTime) { $maxTime = $e.TimeCreated }
                if ($e.RecordId -gt $newSysRecord) { $newSysRecord = $e.RecordId }
            }

            $payloadObj = @{
                client_id      = $clientIp
                hostname       = $hostname
                security_xml   = $secXml
                powershell_xml = $psXml
                system_xml     = $sysXml
                model          = $Model
                # Gio client luc gui (UTC) -> server bu lech dong ho 2 may khi do do tre su kien -> canh bao
                client_sent_utc = (Get-Date).ToUniversalTime().ToString("o")
            }
            $payloadJson = $payloadObj | ConvertTo-Json -Depth 5

            try {
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                # 660s > thoi gian server cho n8n (600s): het gio som -> client gui lai cung lo -> phan tich & canh bao trung
                $resp = Invoke-RestMethod -Uri $ServerUrl -Method POST -Headers $authHeaders -ContentType "application/json; charset=utf-8" -Body ([System.Text.Encoding]::UTF8.GetBytes($payloadJson)) -TimeoutSec 660
                $sw.Stop()
                $elapsedSec = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
                # Server da nhan -> moi chot moc. Thoi gian lui 2s lam vung dem; RecordId chong gui trung.
                $lastSeenTime = $maxTime.AddSeconds(-2)
                $lastSecRecord = $newSecRecord; $lastPsRecord = $newPsRecord; $lastSysRecord = $newSysRecord
                $lastHeartbeat = Get-Date
                $serverOnline = $true

                Write-Host "  [OK SERVER PHAN HOI] Server da nhan va dieu phoi thanh cong!" -ForegroundColor Green
                if ($resp.message) {
                    Write-Host "  * Thong diep Server : $($resp.message)" -ForegroundColor Green
                }
                Write-Host "  * Thoi gian phan hoi: ${elapsedSec}s" -ForegroundColor Gray
                if ($resp.label) {
                    $tgText = if ($resp.telegram_sent) { "DA GUI Telegram" } elseif ($resp.alert_status -eq 'DUPLICATE') { "TRUNG -> khong gui lai Telegram" } else { "khong gui Telegram" }
                    $col = if ($resp.label -eq 'ALERT') { 'Red' } else { 'Green' }
                    Write-Host "  * Ket luan AI       : $($resp.label) ($tgText)" -ForegroundColor $col
                }
                if ($resp.latency -and "$($resp.latency.e2e_from_first_s)" -ne "") {
                    Write-Host "  * Do tre dau-cuoi   : $($resp.latency.e2e_from_first_s)s tu su kien dau tien (AI $($resp.latency.ai_s)s, n8n/Telegram $($resp.latency.notify_s)s)" -ForegroundColor Gray
                }
                Write-Host "====================================================================`n" -ForegroundColor Yellow
                Write-AgentLog -Message "[OK] Da day $totalNew su kien len Server ($elapsedSec s)."
            } catch {
                $sendErr = Format-SendError $_
                Write-Host "  [LOI GUI] Khong the gui du lieu toi Server ($ServerUrl)!" -ForegroundColor Red
                Write-Host "    Chi tiet: $sendErr" -ForegroundColor Red
                Write-Host "    -> Giu lai $totalNew su kien, se gui lai o chu ky sau." -ForegroundColor Yellow
                Write-Host "====================================================================`n" -ForegroundColor Yellow
                $serverOnline = $false
                # Khong de ton dong vo han khi Server tat lau
                $floor = (Get-Date).AddMinutes(-$MaxBacklogMinutes)
                if ($lastSeenTime -lt $floor) { $lastSeenTime = $floor }
                Write-AgentLog -Message "[ERROR] Khong the gui toi Server ($ServerUrl): $sendErr"
            }
        } else {
            # Heartbeat THAT toi Server moi 30s (Dashboard hien Agent "Active")
            if (((Get-Date) - $lastHeartbeat).TotalSeconds -ge $HeartbeatSeconds) {
                $wasOnline = $serverOnline
                $serverOnline = Send-Heartbeat
                $lastHeartbeat = Get-Date
                if ($serverOnline -and -not $wasOnline) {
                    Write-Host "[$nowStr] [OK] Da ket noi lai AI Server ($ServerUrl)." -ForegroundColor Green
                    Write-AgentLog -Message "[OK] Ket noi lai Server."
                } elseif (-not $serverOnline) {
                    Write-Host "[$nowStr] [x] MAT KET NOI Server: $script:lastError" -ForegroundColor Red
                    Write-AgentLog -Message "[ERROR] Heartbeat that bai: $script:lastError"
                }
            }
            if ($cycleCount % 2 -eq 1) {
                $st = if ($serverOnline) { "Da ket noi Server" } else { "CHUA ket noi Server (dang thu lai)" }
                Write-Host "[$nowStr] [*] Dang giam sat Event Log... (Security: 0 | PowerShell: 0) -> $st." -ForegroundColor $(if ($serverOnline) { 'DarkGray' } else { 'Red' })
            }
            if ((Get-Date).AddSeconds(-15) -gt $lastSeenTime) {
                $lastSeenTime = (Get-Date).AddSeconds(-15)
            }
        }
    } catch {
        Write-Host "[$((Get-Date).ToString('HH:mm:ss'))] [EXCEPTION] $($_.Exception.Message)" -ForegroundColor Red
        Write-AgentLog -Message "[EXCEPTION] $($_.Exception.Message)"
    }

    Start-Sleep -Seconds $IntervalSeconds
}
} finally {
    # Chi xoa neu file van la cua chinh tien trinh nay (tranh xoa nham file cua Agent khac)
    try {
        if ((Get-Content -LiteralPath $PidFile -TotalCount 1 -ErrorAction Stop).Trim() -eq "$PID") {
            Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
        }
    } catch {}
    Write-AgentLog -Message "Client Agent dung (PID $PID)."
}
