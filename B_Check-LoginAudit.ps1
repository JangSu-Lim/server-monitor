<#
    B_Check-LoginAudit.ps1   v2   -  logon and remote desktop audit read-out

    2026-11-23 rewrite. v1 counted remote desktop by logon type 10 only and
    reported "no external remote desktop attempts" for EXAMSRV1 on 11-21.
    That was wrong, and the way it was wrong is worth keeping in mind:

      A remote desktop session that is disconnected stays alive on the server.
      Reconnecting to it is NOT a new logon. It shows up as

          4624 type 7   unlock
          4778          session reconnect
          and in the TerminalServices operational log as event 25

      never as type 10. On EXAMSRV1 the whole 11-19 visit - five and a half
      hours from an outside address - produced no type 10 at all.

      4778/4779 only exist if the "Other Logon/Logoff Events" audit subcategory
      is on. It was off, so the security log held nothing either. The visit was
      finally found in the TerminalServices operational log, which is written
      regardless of audit policy and reached back to September.

    So this version reads four sources and says which one each finding came
    from. The operational log is the one to trust when they disagree.

    What it reports
      [1] audit policy - Logon AND Other Logon/Logoff, because the second one
          is what makes reconnects visible in the security log
      [2] how far back the security log reaches
      [3] failed logons (4625), outside vs inside
      [4] remote desktop activity from four sources
      [5] a verdict that says plainly when the answer is inconclusive

    Reading the source addresses
      Internal machines reaching a server through the perimeter appliance are
      rewritten to 59.10.163.x. External traffic keeps its real address. So
      59.10.163.x counts as inside here. Section [4] prints the raw table so
      the addresses can be eyeballed rather than trusted to the classifier.

    This script only reads. Nothing is changed on the server.

    Credential
      Loads .\cred.xml (svc_monitor) by itself - no prompt.

    Usage
        .\B_Check-LoginAudit.ps1                    # 7 days, EXAMSRV1
        .\B_Check-LoginAudit.ps1 -Server 10.0.10.106 -Days 30
        .\B_Check-LoginAudit.ps1 -Days 90           # operational log reaches far

    Note
      The operational log is small and fast. The security log can take a minute
      or two on a busy server.

    This file is deliberately ASCII only, so it survives being copied around
    without a byte order mark. Do not put Korean in it.
#>
param(
    [string[]]$Server  = @('10.0.10.109', '10.0.10.103'),
    [string]$CredPath  = (Join-Path $PSScriptRoot 'cred.xml'),
    [int]$Days         = 7,
    [int]$MaxEvents    = 50000
)

$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------- credential
$cred = $null
if (Test-Path -LiteralPath $CredPath) {
    try { $cred = Import-Clixml -LiteralPath $CredPath } catch { }
}
if (-not $cred -or -not ($cred -is [System.Management.Automation.PSCredential])) {
    Write-Host ("  cannot read credential: {0}" -f $CredPath) -ForegroundColor Red
    exit 1
}

# ------------------------------------------------- what runs on the server
$sb = {
    param($days, $maxEvents)

    $since = (Get-Date).AddDays(-$days)

    # Audit subcategories are addressed by GUID because their display names are
    # translated and would not match on a Korean build.
    $GUID_LOGON = '{0CCE9215-69AE-11D9-BED3-505054503030}'   # Logon
    $GUID_OTHER = '{0CCE921C-69AE-11D9-BED3-505054503030}'   # Other Logon/Logoff

    $r = [ordered]@{
        Host         = $env:COMPUTERNAME
        AuditLogon   = ''
        AuditOther   = ''
        Total4625All = 0
        Oldest       = $null
        RecordCount  = 0
        SizeMB       = 0
        MaxMB        = 0
        LogMode      = ''
        Fail         = @()
        FailTrunc    = $false
        Rdp          = @()      # merged remote desktop findings
        OpLogFound   = $false
        OpLogOldest  = $null
        Err          = ''
    }

    function Raw($guid) {
        try {
            $o = & auditpol /get /subcategory:"$guid" 2>&1
            return (($o | Where-Object { "$_".Trim() -ne '' }) -join ' / ')
        } catch { return 'auditpol failed: ' + $_.Exception.Message }
    }

    try {
        # --- [1]
        $r.AuditLogon = Raw $GUID_LOGON
        $r.AuditOther = Raw $GUID_OTHER
        try {
            $r.Total4625All = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} `
                                             -MaxEvents 1 -ErrorAction Stop).Count
        } catch { $r.Total4625All = 0 }

        # --- [2]
        $li = Get-WinEvent -ListLog Security -ErrorAction SilentlyContinue
        if ($li) {
            $r.RecordCount = $li.RecordCount
            $r.SizeMB      = [math]::Round($li.FileSize / 1MB, 1)
            $r.MaxMB       = [math]::Round($li.MaximumSizeInBytes / 1MB, 1)
            $r.LogMode     = [string]$li.LogMode
        }
        try {
            $r.Oldest = (Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated
        } catch { }

        # --- [3] failed logons. Properties are read by position; ToXml on tens
        #     of thousands of records is far too slow.
        #     4625: TargetUserName = 5, LogonType = 10, IpAddress = 19
        $ev = @()
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$since} `
                                 -MaxEvents $maxEvents -ErrorAction Stop)
        } catch { }
        if ($ev.Count -ge $maxEvents) { $r.FailTrunc = $true }

        $bag = @{}
        foreach ($e in $ev) {
            $p = $e.Properties
            if ($p.Count -lt 20) { continue }
            $k = "{0}`t{1}`t{2}" -f [string]$p[19].Value, [string]$p[5].Value, [string]$p[10].Value
            if ($bag.ContainsKey($k)) { $bag[$k] += 1 } else { $bag[$k] = 1 }
        }
        $r.Fail = @($bag.GetEnumerator() | ForEach-Object {
            $a = $_.Key -split "`t"
            [pscustomobject]@{ Ip = $a[0]; User = $a[1]; Type = $a[2]; Count = $_.Value }
        })

        # --- [4] remote desktop, from four sources.
        $rdp = @()

        # (a)(b) security log 4624, types 10 and 7
        #     4624: TargetUserName = 5, LogonType = 8, IpAddress = 18
        $ev2 = @()
        try {
            $ev2 = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=$since} `
                                  -MaxEvents $maxEvents -ErrorAction Stop)
        } catch { }
        foreach ($e in $ev2) {
            $p = $e.Properties
            if ($p.Count -lt 19) { continue }
            $t = [string]$p[8].Value
            if ($t -ne '10' -and $t -ne '7') { continue }
            $ip = [string]$p[18].Value
            if (-not $ip -or $ip -eq '-') { continue }
            $what = if ($t -eq '10') { 'new logon' } else { 'unlock' }
            $rdp += [pscustomobject]@{
                Time = $e.TimeCreated; Src = 'security 4624'; What = $what
                User = [string]$p[5].Value; Ip = $ip
            }
        }

        # (c) security log 4778 / 4779 - only present when Other Logon/Logoff is on
        #     4778: AccountName=0, AccountDomain=1, LogonID=2, SessionName=3,
        #           ClientName=4, ClientAddress=5
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4778,4779; StartTime=$since} `
                                          -MaxEvents 2000 -ErrorAction Stop)) {
                $p = $e.Properties
                if ($p.Count -lt 6) { continue }
                $what = if ($e.Id -eq 4778) { 'reconnect' } else { 'disconnect' }
                $rdp += [pscustomobject]@{
                    Time = $e.TimeCreated; Src = "security $($e.Id)"; What = $what
                    User = [string]$p[0].Value; Ip = [string]$p[5].Value
                }
            }
        } catch { }

        # (d) TerminalServices operational log. Written regardless of audit
        #     policy and kept far longer, so this is the one to trust.
        #     21 logon, 24 disconnect, 25 reconnect.
        try {
            $op = @(Get-WinEvent -FilterHashtable @{
                        LogName   = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
                        Id        = 21, 24, 25
                        StartTime = $since
                    } -MaxEvents 2000 -ErrorAction Stop)
            $r.OpLogFound = $true
            foreach ($e in $op) {
                $x = [xml]$e.ToXml()
                $d = $x.Event.UserData.EventXML
                $what = switch ($e.Id) { 21 { 'logon' } 24 { 'disconnect' } 25 { 'reconnect' } }
                $rdp += [pscustomobject]@{
                    Time = $e.TimeCreated; Src = 'oplog'; What = $what
                    User = "$($d.User)"; Ip = "$($d.Address)"
                }
            }
            try {
                $r.OpLogOldest = (Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' `
                                               -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated
            } catch { }
        } catch { $r.OpLogFound = $false }

        $r.Rdp = @($rdp)
    }
    catch { $r.Err = $_.Exception.Message }

    [pscustomobject]$r
}

# ------------------------------------------------------------- classifier
function Test-Inside {
    param([string]$Ip)
    if (-not $Ip -or $Ip -eq '-' -or $Ip -eq '::1' -or $Ip -eq '127.0.0.1') { return $true }
    if ($Ip -eq 'LOCAL')                               { return $true }   # console session
    # 2026-12-02: these four were missing, so they read as 'outside'.
    # fe80:* is an IPv6 link-local address - same segment only. It leaked
    # through on BACKUPSRV in the 12/01 measurement and would have produced
    # a fake external logon every day. 0.0.0.0 and 169.254.* mean 'no
    # address' and 'no DHCP'; 100.64-127.* is carrier-grade NAT.
    if ($Ip -eq '0.0.0.0')                             { return $true }
    if ($Ip -like 'fe80:*')                            { return $true }
    if ($Ip -match '^169\.254\.')                      { return $true }
    if ($Ip -match '^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.') { return $true }
    if ($Ip -match '^192\.168\.')                      { return $true }
    if ($Ip -match '^10\.')                            { return $true }
    if ($Ip -match '^172\.(1[6-9]|2[0-9]|3[01])\.')    { return $true }
    if ($Ip -match '^112\.169\.8\.')                   { return $true }   # our server block
    if ($Ip -match '^220\.85\.109\.')                  { return $true }   # our server block
    if ($Ip -match '^59\.10\.163\.')                   { return $true }   # our perimeter appliance
    return $false
}

# ------------------------------------------------------------------- run
$res = $null
$used = ''
foreach ($s in $Server) {
    Write-Host ("  connecting to {0} ..." -f $s)
    try {
        $res = Invoke-Command -ComputerName $s -Credential $cred -ScriptBlock $sb `
                              -ArgumentList $Days, $MaxEvents -ErrorAction Stop
        $used = $s
        break
    }
    catch { Write-Host ("    failed: {0}" -f $_.Exception.Message) -ForegroundColor DarkYellow }
}

if (-not $res) {
    Write-Host "  no server answered. Check the address and WinRM TrustedHosts." -ForegroundColor Red
    exit 1
}
if ($res.Err) {
    Write-Host ("  error on the server: {0}" -f $res.Err) -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host ("=== logon audit v2 : {0}  ({1})  last {2} days ===" -f $used, $res.Host, $Days)

# --- [1]
Write-Host ""
Write-Host "[1] audit policy"
Write-Host ("    Logon              : {0}" -f $res.AuditLogon)
Write-Host ("    Other Logon/Logoff : {0}" -f $res.AuditOther)
$otherOff = ($res.AuditOther -match 'No Auditing' -or $res.AuditOther -match ([char]0xAC10 + [char]0xC0AC + ' ' + [char]0xC5C6 + [char]0xC74C))
if ($otherOff) {
    Write-Host "    -> reconnect events (4778/4779) are NOT being recorded." -ForegroundColor Yellow
    Write-Host "       The operational log in [4] is the only full record." -ForegroundColor Yellow
}
if ($res.Total4625All -eq 0) {
    Write-Host "    the log holds NO failed logon records at all" -ForegroundColor Yellow
    Write-Host "    -> failure auditing is probably off. A zero below proves nothing." -ForegroundColor Yellow
}

# --- [2]
$coverDays = -1
Write-Host ""
Write-Host "[2] log coverage"
if ($res.Oldest) {
    $coverDays = [math]::Round(((Get-Date) - (Get-Date $res.Oldest)).TotalDays, 1)
    Write-Host ("    security    : back to {0:yyyy-MM-dd HH:mm}  ({1} days)" -f $res.Oldest, $coverDays)
} else {
    Write-Host "    security    : could not read"
}
Write-Host ("                  {0:N0} records, {1} MB of {2} MB, mode {3}" -f $res.RecordCount, $res.SizeMB, $res.MaxMB, $res.LogMode)
if ($res.OpLogOldest) {
    $od = [math]::Round(((Get-Date) - (Get-Date $res.OpLogOldest)).TotalDays, 1)
    Write-Host ("    operational : back to {0:yyyy-MM-dd HH:mm}  ({1} days)" -f $res.OpLogOldest, $od)
}
Write-Host "    note: older security records are archived to the monitoring PC"
Write-Host "          at .\seclog-archive\<server>\<server>_YYYY-MM.csv"

# --- [3]
$fail = @($res.Fail)
$out  = @($fail | Where-Object { -not (Test-Inside $_.Ip) })
$ins  = @($fail | Where-Object {      (Test-Inside $_.Ip) })
$outN = 0; $out | ForEach-Object { $outN += $_.Count }
$insN = 0; $ins | ForEach-Object { $insN += $_.Count }

Write-Host ""
Write-Host ("[3] failed logons (4625), last {0} days" -f $Days)
Write-Host ("    from outside : {0,8:N0}   ({1} distinct addresses)" -f $outN, $out.Count)
Write-Host ("    from inside  : {0,8:N0}" -f $insN)
if ($res.FailTrunc) {
    Write-Host ("    NOTE: hit the {0:N0} record cap - the real number is higher" -f $MaxEvents) -ForegroundColor Yellow
}
if ($out.Count -gt 0) {
    Write-Host ""
    Write-Host "    outside sources (all of them):"
    $out | Sort-Object Count -Descending | Select-Object -First 40 |
        Format-Table @{L='count';E={$_.Count};A='right'}, @{L='source';E={$_.Ip}},
                     @{L='user';E={$_.User}}, @{L='type';E={$_.Type}} -AutoSize | Out-String | Write-Host
}

# --- [4]
$rdp     = @($res.Rdp)
$rdpOut  = @($rdp | Where-Object { -not (Test-Inside $_.Ip) })
$rdpIn   = @($rdp | Where-Object {      (Test-Inside $_.Ip) })

Write-Host ("[4] remote desktop activity, last {0} days" -f $Days)
Write-Host ("    operational log present : {0}" -f $(if ($res.OpLogFound) { 'yes' } else { 'NO' }))
Write-Host ("    records from outside    : {0}" -f $rdpOut.Count)
Write-Host ("    records from inside     : {0}" -f $rdpIn.Count)

if ($rdpOut.Count -gt 0) {
    Write-Host ""
    Write-Host "    FROM OUTSIDE - every record:" -ForegroundColor Yellow
    $rdpOut | Sort-Object Time |
        Format-Table @{L='time';E={'{0:MM-dd HH:mm:ss}' -f $_.Time}}, @{L='source';E={$_.Src}},
                     @{L='what';E={$_.What}}, @{L='user';E={$_.User}}, @{L='address';E={$_.Ip}} -AutoSize |
        Out-String | Write-Host

    Write-Host "    distinct outside addresses:"
    $rdpOut | Group-Object Ip | Sort-Object Count -Descending |
        Format-Table @{L='count';E={$_.Count};A='right'}, @{L='address';E={$_.Name}} -AutoSize |
        Out-String | Write-Host
}
if ($rdpIn.Count -gt 0) {
    Write-Host "    inside addresses (top 10, for comparison):"
    $rdpIn | Group-Object Ip | Sort-Object Count -Descending | Select-Object -First 10 |
        Format-Table @{L='count';E={$_.Count};A='right'}, @{L='address';E={$_.Name}} -AutoSize |
        Out-String | Write-Host
}

# --- [5]
Write-Host "[5] verdict"
if (-not $res.OpLogFound) {
    Write-Host "    INCONCLUSIVE - the TerminalServices operational log could not be read." -ForegroundColor Yellow
    Write-Host "    Without it, a reconnect to an existing session can go unseen"
    Write-Host "    entirely when Other Logon/Logoff auditing is off."
}
elseif ($rdpOut.Count -gt 0) {
    Write-Host ("    REMOTE DESKTOP REACHED FROM OUTSIDE - {0} record(s)." -f $rdpOut.Count) -ForegroundColor Red
    Write-Host "    Identify every address above before deciding anything. A known"
    Write-Host "    vendor address is routine; an unknown one is not."
}
elseif ($coverDays -ge 0 -and $coverDays -lt $Days -and -not $res.OpLogOldest) {
    Write-Host ("    PARTIAL - logs only reach back {0} days, not {1}." -f $coverDays, $Days) -ForegroundColor Yellow
}
else {
    Write-Host "    No remote desktop activity from outside in this window." -ForegroundColor Green
    Write-Host "    This now covers new logons, unlocks and reconnects, so it is a"
    Write-Host "    stronger statement than the v1 script could make."
}

Write-Host ""
Write-Host "  Nothing was changed on the server."
