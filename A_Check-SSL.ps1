<#
    A_Check-SSL.ps1   -   SSL certificate watch, run from the monitoring PC

    Why
      2026-11-20: the VIP site certificate has been renewing itself since at
      least 2026-11-16 - win-acme is installed on WEBSRV
      (C:\Program Files (x86)\Tools\win-acme\wacs.exe) under the scheduled
      task "win-acme renew (acme-v02.api.letsencrypt.org)", which runs daily
      and last returned 0.

      Nothing watches it. Let's Encrypt issues 90 day certificates, so if
      that task stops the site goes down about three months later with no
      warning. Same shape as the security log archive that ran silently for
      weeks before anyone noticed.

      6_Check-Automation.ps1 only reads local scheduled tasks and local log
      files, and win-acme lives on another server. Rather than teach the
      checker about remote hosts, this script runs on the monitoring PC,
      reaches out to the server, and writes a local log the checker can
      read like any other job.

    What it checks   (expiry alone is not enough)
      [1] days remaining      - renewal stopped moving the expiry date
      [2] bound to 443        - renewed but the binding still points at the
                                old certificate (expiry looks fine, site
                                serves the stale one)
      [3] scheduled task      - missing, disabled, or last result non-zero.
                                Without this, someone disabling the task
                                only shows up 60 days later.

      win-acme returns 0 when there was nothing to renew, so the task result
      on its own proves very little. The expiry date is the real signal.

    Thresholds
      win-acme renews at roughly 35 days remaining, so neither threshold
      fires on a healthy cycle.
        WarnDays 30  ->  [경고]  logged, does not fail the job
        FailDays 21  ->  [실패]  logged, 6_Check-Automation.ps1 raises it
      21 days is still enough time to issue a certificate by hand.

    Credential
      Loads .\cred.xml (svc_monitor) by itself - no prompt.

    Usage
        .\A_Check-SSL.ps1              # check, write the log
        .\A_Check-SSL.ps1 -Quiet       # log only, no console output

    Register on the monitoring PC (run once, as administrator):
        $a = New-ScheduledTaskAction -Execute 'powershell.exe' `
             -Argument '-NoProfile -ExecutionPolicy Bypass -File "<설치 폴더>\A_Check-SSL.ps1" -Quiet'
        $t = New-ScheduledTaskTrigger -Daily -At 07:30
        Register-ScheduledTask -TaskName 'ServerMon-SSLCheck' -Action $a -Trigger $t `
             -User 'SYSTEM' -RunLevel Highest -Description 'SSL 인증서 잔여일·443 연결·갱신 작업 점검'

    Then add to automation-jobs.json
        name : "SSL 인증서 갱신"
        task : "ServerMon-SSLCheck"
        log  : ".\\ssl-check.log"
        ok   : "checked"
        (failPatterns can stay as they are - this script writes [실패])

    Save this file as UTF-8 with BOM. Without the BOM, PowerShell 5.1 reads
    the Korean log strings as ANSI and "[실패" will not match.
#>
param(
    [string]$LogPath  = (Join-Path $PSScriptRoot 'ssl-check.log'),
    [string]$CredPath = (Join-Path $PSScriptRoot 'cred.xml'),
    [int]$WarnDays    = 30,
    [int]$FailDays    = 21,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- targets
# Add a row here for each certificate worth watching. Server is an address,
# not a hostname - WinRM TrustedHosts on this PC is registered by IP.
$Targets = @(
    @{
        Name   = '예시 웹사이트'
        Server = 'REPLACE_WITH_SERVER_IP'
        Domain = 'www.example.com'
        Task   = 'win-acme renew (acme-v02.api.letsencrypt.org)'
    }
)

# ---------------------------------------------------------------- logging
# Timestamp format matches the other ServerMon logs so Get-LineStamp in
# 6_Check-Automation.ps1 can read it. If that function wants another shape,
# this is the only line to change.
$StampFmt = 'yyyy-MM-dd HH:mm:ss'

$logDir = Split-Path -Parent $LogPath
if ($logDir -and -not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

function Log {
    param([string]$Text)
    $line = '{0}  {1}' -f (Get-Date -Format $StampFmt), $Text
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    if (-not $Quiet) { Write-Host $line }
}

# ------------------------------------------------------------ credential
$cred = $null
if (Test-Path -LiteralPath $CredPath) {
    try { $cred = Import-Clixml -LiteralPath $CredPath } catch { }
}
if (-not $cred -or -not ($cred -is [System.Management.Automation.PSCredential])) {
    Log ('[실패] SSL 점검 시작 불가 - 자격증명을 읽을 수 없음: {0}' -f $CredPath)
    exit 1
}

# ------------------------------------------------- what runs on the server
$sb = {
    param($domain, $taskName)

    $r = [ordered]@{
        Found          = $false
        Subject        = ''
        Issuer         = ''
        NotAfter       = $null
        Thumbprint     = ''
        CertCount      = 0
        Bound          = $false
        BoundPorts     = ''
        BindingChecked = $false
        TaskFound      = $false
        TaskState      = ''
        TaskLastRun    = $null
        TaskLastResult = $null
        Err            = ''
    }

    try {
        # --- the certificate. WebHosting is where win-acme puts it; My is
        #     checked too in case the store was changed.
        $certs = @()
        foreach ($store in 'WebHosting', 'My') {
            $p = "Cert:\LocalMachine\$store"
            if (Test-Path $p) {
                $certs += Get-ChildItem $p -ErrorAction SilentlyContinue | Where-Object {
                    $_.Subject -like "*$domain*" -or
                    ($_.DnsNameList -and (@($_.DnsNameList | ForEach-Object { $_.Unicode }) -contains $domain))
                }
            }
        }
        $r.CertCount = @($certs).Count
        $c = $certs | Sort-Object NotAfter -Descending | Select-Object -First 1
        if ($c) {
            $r.Found      = $true
            $r.Subject    = $c.Subject
            $r.Issuer     = $c.Issuer
            $r.NotAfter   = $c.NotAfter
            $r.Thumbprint = $c.Thumbprint
        }

        # --- is that certificate the one actually served on 443?
        #     IIS:\SslBindings is read instead of netsh, whose output is
        #     localised and would need language-dependent parsing.
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        if (Test-Path 'IIS:\SslBindings') {
            $r.BindingChecked = $true
            $bind = @(Get-ChildItem 'IIS:\SslBindings' -ErrorAction SilentlyContinue)
            if ($c -and $bind.Count -gt 0) {
                $hit = @($bind | Where-Object { $_.Thumbprint -eq $c.Thumbprint })
                if ($hit.Count -gt 0) {
                    $r.Bound      = $true
                    $r.BoundPorts = (($hit | ForEach-Object { $_.Port }) | Sort-Object -Unique) -join ','
                }
            }
        }

        # --- the renewal task
        $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if (-not $t) {
            # fall back to a full scan - the task may sit in a subfolder
            $t = Get-ScheduledTask -ErrorAction SilentlyContinue |
                 Where-Object { $_.TaskName -eq $taskName } | Select-Object -First 1
        }
        if ($t) {
            $r.TaskFound = $true
            $r.TaskState = [string]$t.State
            $i = $null
            try { $i = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue } catch { }
            if ($i) {
                $r.TaskLastRun    = $i.LastRunTime
                $r.TaskLastResult = $i.LastTaskResult
            }
        }
    }
    catch { $r.Err = $_.Exception.Message }

    [pscustomobject]$r
}

# ------------------------------------------------------------------- run
$total   = 0
$failed  = 0
$minDays = [int]::MaxValue

foreach ($t in $Targets) {
    $total++
    $label = '{0} ({1})' -f $t.Name, $t.Domain

    $res = $null
    try {
        $res = Invoke-Command -ComputerName $t.Server -Credential $cred `
                              -ScriptBlock $sb -ArgumentList $t.Domain, $t.Task -ErrorAction Stop
    }
    catch {
        Log ('[실패] {0}: 서버 접속 불가 {1} - {2}' -f $label, $t.Server, $_.Exception.Message)
        $failed++
        continue
    }

    if ($res.Err) {
        Log ('[실패] {0}: 서버에서 점검 중 오류 - {1}' -f $label, $res.Err)
        $failed++
        continue
    }

    # --- [1] the certificate and how long it has left
    if (-not $res.Found) {
        Log ('[실패] {0}: 인증서를 찾을 수 없음 (WebHosting·개인 저장소 모두)' -f $label)
        $failed++
        continue
    }

    $days = [int][math]::Floor(((Get-Date $res.NotAfter) - (Get-Date)).TotalDays)
    if ($days -lt $minDays) { $minDays = $days }

    $issuer = $res.Issuer
    if ($issuer -match 'O=([^,]+)') { $issuer = $Matches[1].Trim() }

    $head = '{0}: 만료 {1:yyyy-MM-dd}, 잔여 {2}일, 발급 {3}' -f $label, $res.NotAfter, $days, $issuer

    if ($days -lt 0) {
        Log ('[실패] {0} - 이미 만료됨' -f $head)
        $failed++
    }
    elseif ($days -le $FailDays) {
        Log ('[실패] {0} - 자동 갱신이 멈춘 것으로 보임, 수동 발급 검토' -f $head)
        $failed++
    }
    elseif ($days -le $WarnDays) {
        Log ('[경고] {0} - 갱신 시점이 지났는데 만료일이 그대로임' -f $head)
    }
    else {
        Log ('  {0}' -f $head)
    }

    # --- [2] is it the one being served
    if ($res.BindingChecked) {
        if ($res.Bound) {
            Log ('    443 연결 확인 - 포트 {0}, 지문 {1}' -f $res.BoundPorts, $res.Thumbprint.Substring(0, 8))
        }
        else {
            Log ('[실패] {0}: 최신 인증서가 어느 포트에도 연결되지 않음 - 갱신은 됐으나 교체가 안 된 상태' -f $label)
            $failed++
        }
    }
    else {
        Log ('    443 연결 미확인 - IIS 관리 모듈을 읽을 수 없음')
    }

    # --- [3] the renewal task itself
    if (-not $res.TaskFound) {
        Log ('[실패] {0}: 갱신 예약작업이 없음 - "{1}"' -f $label, $t.Task)
        $failed++
    }
    elseif ($res.TaskState -eq 'Disabled') {
        Log ('[실패] {0}: 갱신 예약작업이 사용 중지됨 - "{1}"' -f $label, $t.Task)
        $failed++
    }
    elseif ($null -ne $res.TaskLastResult -and $res.TaskLastResult -ne 0) {
        Log ('[실패] {0}: 갱신 작업 마지막 결과 {1} (0이 정상), 실행 {2:yyyy-MM-dd HH:mm}' -f $label, $res.TaskLastResult, $res.TaskLastRun)
        $failed++
    }
    else {
        $lr = '기록 없음'
        if ($res.TaskLastRun) { $lr = '{0:yyyy-MM-dd HH:mm}' -f $res.TaskLastRun }
        Log ('    갱신 작업 정상 - 상태 {0}, 마지막 실행 {1}, 결과 {2}' -f $res.TaskState, $lr, $res.TaskLastResult)
    }
}

# --------------------------------------------------------------- summary
if ($minDays -eq [int]::MaxValue) { $minDays = -1 }

if ($failed -gt 0) {
    # Deliberately without the word the automation job watches for, so a run
    # that found a problem cannot read as healthy.
    Log ('[실패] SSL 점검 - 문제 {0}건, 대상 {1}건, 최소 잔여 {2}일 - 위 줄 참고' -f $failed, $total, $minDays)
    exit 1
}
else {
    Log ('checked {0} certificate(s), min {1} days left' -f $total, $minDays)
    exit 0
}