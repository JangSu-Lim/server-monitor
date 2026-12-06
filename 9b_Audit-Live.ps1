<#
  9b_Audit-Live.ps1
  Live-server audit. Complements 9_Weekly-Audit.ps1 (which reads the baseline DB).

  IMPORTANT: keep this file pure ASCII.
    Notepad re-encodes Korean comments and the mangled bytes break quote pairs,
    which corrupted this script on 2026-09-07. All comments are English for that
    reason. Do not add Hangul here.

  Why a separate file:
    The DB-based audit always works. These checks need a live WinRM session, so
    they can fail per-server. Keeping them apart means a WinRM outage never
    silences the baseline audit.

  Checks:
    [9]   Kernel drivers     unsigned / loaded from ProgramData, Users, Temp.
    [10]  hosts file         AV vendor domains blackholed to 0.0.0.0.
    [11]  WMI subscriptions  fileless persistence.
    [11b] Local accounts     admin_member only sees the Administrators group.
    [14]  Autostart          Run / RunOnce / Startup / Winlogon.
    [15]  Scheduled tasks    name patterns and binary signatures, full sweep.
    [16]  Root certificates  a rogue root CA enables transparent MITM.
    [17]  AppInit / IFEO     DLL injection and debugger hijack.
    [18]  Proxy settings     outbound redirection.
    [19]  Service accounts   privilege change via StartName.
    [20]  Business binaries  signature state, not hashes - normal patching passes.
    [21]  Audit policy       4688 was enabled 2026-09-03; verify it stays on.
    [22]  Defender exclusions  malware commonly adds ProgramData / .exe exclusions.
    [12]  Security posture   LSA / SMB signing / UAC / RDP NLA.   (-Monthly)
    [13]  Patch level        last hotfix per server.              (-Monthly)

  Usage:
    .\9b_Audit-Live.ps1                 weekly set
    .\9b_Audit-Live.ps1 -Monthly        adds [12][13]
    .\9b_Audit-Live.ps1 -Telegram       send summary
#>

param(
    [string]$Db       = (Join-Path $PSScriptRoot 'monitoring.db'),
    [switch]$Monthly,
    [switch]$Telegram
)

# Monthly mode runs daily but only acts on the 1st.
# PowerShell cannot build a "monthly on day 1" trigger directly.
if ($Monthly -and (Get-Date).Day -ne 1) { return }

$ErrorActionPreference = 'Continue'
Import-Module PSSQLite -ErrorAction SilentlyContinue

$here = $PSScriptRoot
$cfg  = Import-PowerShellDataFile -Path "$here\config.psd1"
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent "$here\config.psd1") $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준

# 백업·복제 제품의 실행 파일·트레이 이름 (config.psd1 ServiceNames)
$snReplProcs = @('repl_engine.exe', 'repl_manager.exe', 'repl_console.exe')
$snTray      = 'BackupTray'
if ($cfg.ServiceNames) {
    if ($cfg.ServiceNames.ReplicationProcesses) { $snReplProcs = @($cfg.ServiceNames.ReplicationProcesses) }
    if ($cfg.ServiceNames.BackupTrayProcess)    { $snTray      = $cfg.ServiceNames.BackupTrayProcess }
}

# ---------------------------------------------------------------- credentials
$cred  = Import-Clixml (Join-Path $PSScriptRoot 'cred.xml')
$cred2 = $null
if (Test-Path (Join-Path $PSScriptRoot 'cred_examsrv1.xml')) {
    $cred2 = Import-Clixml (Join-Path $PSScriptRoot 'cred_examsrv1.xml')
}

$targets = foreach ($s in $cfg.Servers) {
    $c = if ($s.Code -eq 'EXAMSRV1' -and $cred2) { $cred2 } else { $cred }
    [pscustomobject]@{ Code = $s.Code; Host = $s.Host; Cred = $c }
}

$findings   = New-Object System.Collections.ArrayList
$unreached  = New-Object System.Collections.ArrayList

function Add-Finding($sev, $cat, $server, $detail) {
    [void]$findings.Add([pscustomobject]@{
        Severity = $sev; Category = $cat; Server = $server; Detail = $detail
    })
}

$line = '=' * 78
Write-Host ""
Write-Host $line
$mode = if ($Monthly) { 'MONTHLY' } else { 'WEEKLY' }
Write-Host ("  LIVE AUDIT ({0})   {1}" -f $mode, (Get-Date -Format 'yyyy-MM-dd HH:mm'))
Write-Host $line

# ------------------------------------------------------------- remote payload
$probe = {
    param($DoMonthly)

    $out = [ordered]@{
        Computer   = $env:COMPUTERNAME
        Drivers    = @()
        Hosts      = @()
        Wmi        = @()
        Accounts   = @()
        Autostart  = @()
        Tasks      = @()
        Certs      = @()
        Injection  = @()
        Proxy      = @()
        SvcAccount = @()
        BizBin     = @()
        AuditPol   = @()
        Exclusions = @()
        Security   = $null
        Patch      = $null
    }

    $badPath = '\\ProgramData\\|\\Users\\|\\Temp\\|\\AppData\\|\\Public\\|\\PerfLogs\\'

    function Get-SigStatus($p) {
        if (-not $p) { return 'NoPath' }
        $q = ($p -replace '^\\\?\?\\', '') -replace '^"([^"]+)".*', '$1'
        $q = ($q -split '\s+-|\s+/')[0].Trim('"')
        if (-not (Test-Path $q)) {
            # A task or Run entry may be registered as a bare name
            # (powershell.exe, cmd.exe). There is no path to test, so look it
            # up on PATH before calling it missing - 2026-10-19 VIP_DB_Backup
            # was flagged HIGH that way while running fine every night.
            if ($q -notmatch '[\\/]') {
                try {
                    $r = (Get-Command $q -CommandType Application -ErrorAction Stop |
                          Select-Object -First 1).Source
                    if ($r) { $q = $r }
                } catch {}
            }
            if (-not (Test-Path $q)) { return 'NoFile' }
        }
        try { return (Get-AuthenticodeSignature $q -ErrorAction Stop).Status } catch { return 'Error' }
    }

    # --- [9] kernel drivers -------------------------------------------------
    try {
        $out.Drivers = @(
            Get-CimInstance Win32_SystemDriver -ErrorAction Stop | ForEach-Object {
                $p = $_.PathName
                if (-not $p) { return }
                $p = ($p -replace '^\\\?\?\\', '') -replace '^"([^"]+)".*', '$1'
                if ($p -notmatch $badPath) { return }
                "{0}|{1}|{2}|{3}" -f $_.Name, $_.State, (Get-SigStatus $p), $p
            }
        )
        $out.Drivers += @(
            Get-CimInstance Win32_SystemDriver -Filter "State='Running'" -ErrorAction Stop | ForEach-Object {
                $p = $_.PathName
                if (-not $p) { return }
                $p = ($p -replace '^\\\?\?\\', '') -replace '^"([^"]+)".*', '$1'
                if ($p -match $badPath) { return }
                if (-not (Test-Path $p)) { return }
                $st = Get-SigStatus $p
                if ($st -ne 'Valid') { "{0}|{1}|{2}|{3}" -f $_.Name, $_.State, $st, $p }
            }
        )
    } catch {}

    # --- [10] hosts file ----------------------------------------------------
    try {
        $hp = "$env:SystemRoot\System32\drivers\etc\hosts"
        if (Test-Path $hp) {
            $out.Hosts = @(Get-Content $hp -ErrorAction Stop |
                Where-Object { $_ -match '^\s*[0-9a-fA-F:.]+\s+\S' -and $_ -notmatch '^\s*#' })
        }
    } catch {}

    # --- [11] WMI permanent event subscriptions -----------------------------
    try {
        $filters   = @(Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction Stop |
                       ForEach-Object { "FILTER|{0}|{1}" -f $_.Name, ($_.Query -replace '\s+',' ') })
        $consumers = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop |
                       ForEach-Object {
                           $extra = ''
                           if ($_.CommandLineTemplate) { $extra = $_.CommandLineTemplate }
                           elseif ($_.ScriptText)      { $extra = ($_.ScriptText -replace '\s+',' ') }
                           "CONSUMER|{0}|{1}|{2}" -f $_.Name, $_.CimClass.CimClassName, $extra
                       })
        $out.Wmi = $filters + $consumers
    } catch {}

    # --- [11b] local accounts -----------------------------------------------
    try {
        $out.Accounts = @(
            Get-LocalUser -ErrorAction Stop | ForEach-Object {
                "{0}|{1}|{2}|{3}" -f $_.Name, $_.Enabled,
                    $(if ($_.LastLogon) { $_.LastLogon.ToString('yyyy-MM-dd') } else { 'never' }),
                    $(if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('yyyy-MM-dd') } else { 'unknown' })
            }
        )
    } catch {}

    # --- [14] autostart -----------------------------------------------------
    try {
        $runKeys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
            'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
            'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        )
        foreach ($k in $runKeys) {
            $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
            if (-not $p) { continue }
            $short = ($k -split '\\')[-1]
            $hive  = if ($k -like 'HKLM*') { 'HKLM' } else { 'HKCU' }
            $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                $out.Autostart += "RUN|{0}\{1}|{2}|{3}|{4}" -f `
                    $hive, $short, $_.Name, (Get-SigStatus $_.Value), $_.Value
            }
        }

        foreach ($d in @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
                         "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup")) {
            if (-not (Test-Path $d)) { continue }
            Get-ChildItem $d -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -ne 'desktop.ini' } |
                ForEach-Object { $out.Autostart += "STARTUP|{0}|{1}" -f $_.Name, $_.FullName }
        }

        $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
        if ($wl) {
            $out.Autostart += "WINLOGON|Shell|{0}"    -f $wl.Shell
            $out.Autostart += "WINLOGON|Userinit|{0}" -f $wl.Userinit
        }
    } catch {}

    # --- [15] scheduled tasks -----------------------------------------------
    try {
        $out.Tasks = @(
            Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
                $t    = $_
                $exec = ($t.Actions | Where-Object { $_.Execute } | Select-Object -First 1).Execute
                if (-not $exec) { return }
                $usr = ''
                try { $usr = $t.Principal.UserId } catch {}
                "{0}|{1}|{2}|{3}|{4}|{5}" -f `
                    $t.TaskPath, $t.TaskName, $t.State, $usr, (Get-SigStatus $exec), $exec
            }
        )
    } catch {}

    # --- [16] root certificate store ----------------------------------------
    try {
        $out.Certs = @(
            Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Stop | ForEach-Object {
                "{0}|{1}|{2}" -f $_.Thumbprint, $_.NotAfter.ToString('yyyy-MM-dd'), $_.Subject
            }
        )
    } catch {}

    # --- [17] AppInit_DLLs / IFEO -------------------------------------------
    try {
        foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
                       'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
            $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
            if ($p -and $p.AppInit_DLLs) {
                $out.Injection += "APPINIT|{0}|LoadAppInit={1}" -f $p.AppInit_DLLs, $p.LoadAppInit_DLLs
            }
        }
        Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue |
            ForEach-Object {
                $dbg = (Get-ItemProperty $_.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger
                if ($dbg) { $out.Injection += "IFEO|{0}|{1}" -f $_.PSChildName, $dbg }
            }
    } catch {}

    # --- [18] proxy settings ------------------------------------------------
    # Korean Windows answers with its own wording, so match on the absence of a
    # proxy server rather than the English word DIRECT only.
    try {
        $ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
        if ($ie) {
            if ($ie.ProxyEnable -eq 1) { $out.Proxy += "IE|ProxyServer|{0}" -f $ie.ProxyServer }
            if ($ie.AutoConfigURL)     { $out.Proxy += "IE|AutoConfigURL|{0}" -f $ie.AutoConfigURL }
        }
        $wh = (netsh winhttp show proxy 2>&1 | Out-String)
        $whFlat = ($wh -replace '\s+', ' ').Trim()
        # ProxyServer line only appears when a proxy is actually configured.
        if ($whFlat -match 'ProxyServer|Proxy Server' -and $whFlat -notmatch 'DIRECT') {
            $out.Proxy += "WINHTTP|{0}" -f $whFlat
        }
    } catch {}

    # --- [19] service logon accounts ----------------------------------------
    try {
        $out.SvcAccount = @(
            Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
                "{0}|{1}|{2}" -f $_.Name, $_.StartName, $_.State
            }
        )
    } catch {}

    # --- [20] business binary signatures ------------------------------------
    try {
        $bizPaths = @(
            # 서명을 확인할 업무 프로그램 실행파일. 운영 환경의 프로그램 경로를 여기에 추가한다
            'C:\Program Files\Microsoft SQL Server\*\MSSQL\Binn\sqlservr.exe'
            'C:\Program Files\nodejs\node.exe'
        )
        foreach ($bp in $bizPaths) {
            Get-ChildItem $bp -ErrorAction SilentlyContinue | ForEach-Object {
                $out.BizBin += "{0}|{1}|{2}" -f $_.Name, (Get-SigStatus $_.FullName), $_.FullName
            }
        }
    } catch {}

    # --- [21] audit policy --------------------------------------------------
    # Korean Windows does not accept the English subcategory name - use the GUID.
    # Keep the raw output so a wrong verdict can be traced.
    try {
        $r = auditpol /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" 2>&1 | Out-String
        $flat = ($r -replace '\s+', ' ').Trim()
        $on = ($flat -match 'Success') -or ($flat -match ([char]0xC131 + [char]0xACF5))
        $cl = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
                 -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
        $out.AuditPol += "ProcessCreation|{0}|CmdLine={1}|raw={2}" -f `
            $(if ($on) { 'on' } else { 'OFF' }), $cl, $flat
    } catch { $out.AuditPol += "ProcessCreation|unknown|CmdLine=|raw=" }

    # --- [22] Defender exclusions -------------------------------------------
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        foreach ($x in $mp.ExclusionPath)      { $out.Exclusions += "PATH|$x" }
        foreach ($x in $mp.ExclusionProcess)   { $out.Exclusions += "PROC|$x" }
        foreach ($x in $mp.ExclusionExtension) { $out.Exclusions += "EXT|$x" }
    } catch { $out.Exclusions += "UNAVAILABLE|Defender engine not running" }

    if ($DoMonthly) {
        function RegVal($p, $n) { try { (Get-ItemProperty $p -Name $n -ErrorAction Stop).$n } catch { $null } }
        $out.Security = [ordered]@{
            LsaRunAsPPL       = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
            LmCompatLevel     = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
            RestrictAnonymous = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymous'
            SmbServerSigning  = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature'
            UacEnabled        = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
            RdpNla            = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
            RdpDisabled       = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
            WdigestUseLogonCred = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
        }

        # SMB1: the registry value is not the live state. Use the cmdlet.
        try { $out.Security.Smb1Actual = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol }
        catch { $out.Security.Smb1Actual = $null }

        try {
            $h = Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 1
            $out.Patch = "{0}|{1}" -f $h.HotFixID, $h.InstalledOn.ToString('yyyy-MM-dd')
        } catch { $out.Patch = 'unknown' }
    }

    [pscustomobject]$out
}

# ------------------------------------------------------------------- collect
Write-Host "`n[*] collecting from servers..."
# Signature checks walk hundreds of files, so the default timeout is not enough.
$sopt = New-PSSessionOption -OperationTimeout 900000 -OpenTimeout 60000
$data = @{}
foreach ($t in $targets) {
    try {
        $r = Invoke-Command -ComputerName $t.Host -Credential $t.Cred -ScriptBlock $probe `
                -ArgumentList $Monthly.IsPresent -SessionOption $sopt -ErrorAction Stop
        $data[$t.Code] = $r
        Write-Host ("    {0,-12} ok" -f $t.Code) -ForegroundColor DarkGray
    } catch {
        [void]$unreached.Add($t.Code)
        Add-Finding 'MED' 'unreachable' $t.Code ("collection failed: " + $_.Exception.Message)
        Write-Host ("    {0,-12} FAILED" -f $t.Code) -ForegroundColor Red
    }
}

# ----------------------------------------------------------- [9] drivers
# Exceptions go by driver NAME, never by folder.
$drvIgnore = @(
    '^MpKslDrv'
    '^WdFilter'
    '^WdNisDrv'
) -join '|'

Write-Host "`n[9] Kernel drivers - unsigned or in unusual locations"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($d in $data[$code].Drivers) {
        if (($d -split '\|')[0] -match $drvIgnore) { continue }
        $hit++
        Add-Finding 'HIGH' 'driver' $code $d
        Write-Host ("    [HIGH] {0,-12} {1}" -f $code, $d) -ForegroundColor Red
    }
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ----------------------------------------------------------- [10] hosts
# Blackholing AV vendor domains (0.0.0.x) via hosts is a common tampering
# technique, so anything outside the approved patterns below is reported.
# Add the entries that are expected in your environment (internal name
# resolution, vendor maintenance servers) to $hostsOk.
$hostsOk = @(
    '^\s*127\.0\.0\.1\s+localhost'
    '^\s*::1\s+localhost'
    '^\s*10\.0\.10\.'                     # internal server names (example range)
) -join '|'
Write-Host "`n[10] hosts file entries"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($h in $data[$code].Hosts) {
        if ($h -match $hostsOk) { continue }
        $hit++
        Add-Finding 'HIGH' 'hosts' $code $h.Trim()
        Write-Host ("    [HIGH] {0,-12} {1}" -f $code, $h.Trim()) -ForegroundColor Red
    }
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ----------------------------------------------------------- [11] WMI
$wmiIgnore = 'SCM Event Log'
Write-Host "`n[11] WMI permanent event subscriptions"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($w in $data[$code].Wmi) {
        if ($w -match $wmiIgnore) { continue }
        $hit++
        Add-Finding 'HIGH' 'wmi_subscription' $code $w
        Write-Host ("    [HIGH] {0,-12} {1}" -f $code, $w) -ForegroundColor Red
    }
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ---------------------------------------------------------- [11b] accounts
# sql_serviced: MSSQL service account on WEBSRV. The other servers were switched
# to NT Service accounts later; WEBSRV was left as-is. Confirmed 2026-09-07.
$acctOk = '^(Administrator|Guest|DefaultAccount|WDAGUtilityAccount|svc_monitor|sql_serviced)\|'
Write-Host "`n[11b] Local accounts"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($a in $data[$code].Accounts) {
        if ($a -match $acctOk) { continue }
        $hit++
        Add-Finding 'HIGH' 'local_account' $code $a
        Write-Host ("    [HIGH] {0,-12} {1}" -f $code, $a) -ForegroundColor Red
    }
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ---------------------------------------------------------- [14] autostart
# Winlogon expected values:
#   Shell    = explorer.exe
#   Userinit = C:\Windows\system32\userinit.exe,
$autoOk = @(
    'SecurityHealth'                  # Windows Defender tray
    $snTray                           # backup product tray (config.psd1 ServiceNames)
    'vmtoolsd'
    '\|bacstray\|'                    # Broadcom NIC tool - unsigned but genuine
    '\|IHIRADUR\|'                    # HIRA DUR
    '\|Softforum CSP\|'               # certificate module
    '\|AzureArcSetup\|'
    'msedge_cleanup'                  # Edge update temp entry
    'McAfee Security Scan Plus'       # WEBSRV startup, keep decision 2026-09-07
) -join '|'

Write-Host "`n[14] Autostart entries (Run / Startup / Winlogon)"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($a in $data[$code].Autostart) {
        $parts = $a -split '\|'

        if ($parts[0] -eq 'WINLOGON') {
            $val = $parts[2]
            $ok = ($parts[1] -eq 'Shell'    -and $val -eq 'explorer.exe') -or
                  ($parts[1] -eq 'Userinit' -and $val -match '^C:\\Windows\\system32\\userinit\.exe,?$')
            if ($ok) { continue }
            $hit++
            Add-Finding 'HIGH' 'autostart' $code $a
            Write-Host ("    [HIGH] {0,-12} {1}" -f $code, $a) -ForegroundColor Red
            continue
        }

        if ($a -match $autoOk) { continue }
        $sev = if ($a -match '\|NoFile\||\|NotSigned\||\|Error\|') { 'HIGH' } else { 'MED' }
        $hit++
        Add-Finding $sev 'autostart' $code $a
        Write-Host ("    [{0,-4}] {1,-12} {2}" -f $sev, $code, $a) -ForegroundColor $(if($sev -eq 'HIGH'){'Red'}else{'Yellow'})
    }
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ------------------------------------------------------- [15] scheduled tasks
$taskPathOk = '^\\Microsoft\\Windows\\'
$taskNameOk = @(
    '^ServerMon-'
    '^FixDefender'
    '^FullScanNow'
    '^PM2-Resurrect'
    '^Sentinel'
    '^GoogleUpdate|^MicrosoftEdge|^Adobe|^Opera'
    '^appuriverifier'         # Windows built-in, confirmed 2026-09-07
) -join '|'

Write-Host "`n[15] Scheduled tasks - name pattern and binary signature"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($t in $data[$code].Tasks) {
        $parts = $t -split '\|'
        $tpath = $parts[0]; $tname = $parts[1]; $tsig = $parts[4]

        if ($tname -match $taskNameOk) { continue }

        $flag = $null
        if ($tname -cmatch '^[A-Z]{6,}$' -or $tname -cmatch '^[a-z]{8,}$') { $flag = 'random-looking name' }
        elseif ($tsig -in @('NotSigned','Error') -and $tpath -notmatch $taskPathOk) { $flag = 'unsigned binary' }
        elseif ($tsig -eq 'NoFile' -and $tpath -notmatch $taskPathOk) { $flag = 'missing binary' }

        if (-not $flag) { continue }
        $hit++
        Add-Finding 'HIGH' 'sched_task' $code ("{0} [{1}]" -f $t, $flag)
        Write-Host ("    [HIGH] {0,-12} {1} [{2}]" -f $code, $t, $flag) -ForegroundColor Red
    }
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# --------------------------------------------------------- [16] certificates
# Compare thumbprints across servers instead of keeping a fixed baseline.
# A cert present on only one server is the interesting case.
Write-Host "`n[16] Root certificate store"
$certCount = @{}
foreach ($code in $data.Keys) {
    foreach ($c in $data[$code].Certs) {
        $tp = ($c -split '\|')[0]
        if (-not $certCount.ContainsKey($tp)) { $certCount[$tp] = @() }
        $certCount[$tp] += $code
    }
}
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($c in $data[$code].Certs) {
        $tp = ($c -split '\|')[0]
        if ($certCount[$tp].Count -gt 1) { continue }
        # Well-known public CAs. Servers were built at different times so the
        # root store differs slightly - that alone is not a signal.
        # A cert from an unknown issuer on a single server still shows up.
        # O= value can be quoted (O="GoDaddy.com, Inc."), so match the issuer
        # name anywhere in the subject rather than anchoring on O=.
        if ($c -match '(NAVER|Sectigo|Microsoft|Starfield|SecureTrust|GlobalSign|GoDaddy|Thawte|DigiCert|Entrust|VeriSign|COMODO|Amazon Root|Google Trust)') { continue }
        # IIS / WinRM self-signed service certs
        if ($c -match 'CN=(WMSvc-|WinRM)') { continue }
        # Expired roots that Windows redistributes. Deleting them does not
        # stick - the automatic root update brings them back. Harmless because
        # Windows checks expiry during validation.
        if ($c -match 'CN=AddTrust External CA Root') { continue }
        # Self-signed machine certs (CN = own hostname) are generated by
        # the backup product / IIS and are expected.
        if ($c -match ('CN=' + [regex]::Escape($code) + '$')) { continue }
        if ($c -match ('CN=' + [regex]::Escape($code) + '\\')) { continue }
        $hit++
        Add-Finding 'MED' 'root_cert' $code $c
        Write-Host ("    [MED ] {0,-12} {1}" -f $code, $c) -ForegroundColor Yellow
    }
}
if ($hit -eq 0) { Write-Host "    clean (no server-unique root certs)" -ForegroundColor Green }

# ------------------------------------------------------ [17] AppInit / IFEO
# 2026-09-07: 13 Windows Update binaries per server have Debugger = "/" on
# 6 servers (78 total). That silently prevents them from running - same goal
# as the disabled wuauserv/bits/UsoSvc services, a different layer.
# Removal is part of the 9/8 maintenance.
Write-Host "`n[17] AppInit_DLLs / IFEO debugger"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($i in $data[$code].Injection) {
        $hit++
        Add-Finding 'HIGH' 'injection' $code $i
        Write-Host ("    [HIGH] {0,-12} {1}" -f $code, $i) -ForegroundColor Red
    }
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ------------------------------------------------------------- [18] proxy
Write-Host "`n[18] Proxy settings"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($p in $data[$code].Proxy) {
        $hit++
        Add-Finding 'HIGH' 'proxy' $code $p
        Write-Host ("    [HIGH] {0,-12} {1}" -f $code, $p) -ForegroundColor Red
    }
}
if ($hit -eq 0) { Write-Host "    clean (all direct)" -ForegroundColor Green }

# --------------------------------------------------- [19] service accounts
# A service whose logon account differs across servers is the signal.
Write-Host "`n[19] Service logon accounts (per-server differences)"
$svcSeen = @{}
foreach ($code in $data.Keys) {
    foreach ($s in $data[$code].SvcAccount) {
        $n = ($s -split '\|')[0]
        $a = ($s -split '\|')[1]
        $k = "$n|$a"
        if (-not $svcSeen.ContainsKey($k)) { $svcSeen[$k] = @() }
        $svcSeen[$k] += $code
    }
}
$svcByName = @{}
foreach ($k in $svcSeen.Keys) {
    $n = ($k -split '\|')[0]
    if (-not $svcByName.ContainsKey($n)) { $svcByName[$n] = @() }
    $svcByName[$n] += $k
}
# MSSQL on WEBSRV still uses a local account while the others moved to
# NT Service. Known and accepted - confirmed 2026-09-07.
$svcNameOk = '^(MSSQLSERVER|SQLSERVERAGENT)$'
$hit = 0
foreach ($n in $svcByName.Keys | Sort-Object) {
    if ($svcByName[$n].Count -le 1) { continue }
    if ($n -match $svcNameOk) { continue }
    $hit++
    $detail = ($svcByName[$n] | ForEach-Object {
        "{0} -> {1}" -f (($_ -split '\|')[1]), (($svcSeen[$_]) -join ',')
    }) -join '  /  '
    Add-Finding 'MED' 'service_account' 'ALL' ("{0}: {1}" -f $n, $detail)
    Write-Host ("    [MED ] {0,-20} {1}" -f $n, $detail) -ForegroundColor Yellow
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ------------------------------------------------ [20] business binaries
# Signature state only. Binary replacement breaks the signature; a normal
# vendor patch keeps it valid. Several line-of-business apps ship unsigned,
# so those are whitelisted by name.
$bizKnownUnsigned = @(
    'EmrClient.exe','OrderClient.exe','ImageViewer.exe','ClaimClient.exe'
    $snReplProcs                      # replication product (config.psd1 ServiceNames)
    'MsgService.exe','MsgSend.exe','MsgControl.exe','BackupAgent.exe'
    'CloudBackup.*\.exe','unins000.exe'
    'mysqld.exe','tomcat8.exe'
) -join '|'

Write-Host "`n[20] Business application binaries"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($b in $data[$code].BizBin) {
        $parts = $b -split '\|'
        $name = $parts[0]; $sig = $parts[1]
        if ($sig -eq 'Valid') { continue }
        if ($sig -eq 'NotSigned' -and $name -match $bizKnownUnsigned) { continue }
        $hit++
        $sev = if ($sig -in @('HashMismatch','NotTrusted','Error')) { 'HIGH' } else { 'MED' }
        Add-Finding $sev 'business_binary' $code $b
        Write-Host ("    [{0,-4}] {1,-12} {2}" -f $sev, $code, $b) -ForegroundColor $(if($sev -eq 'HIGH'){'Red'}else{'Yellow'})
    }
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ---------------------------------------------------------- [21] audit policy
# 4688 was enabled on 5 servers on 2026-09-03. EMR1 / EXAMSRV1 / EXAMREPL
# were deliberately left off, so OFF there is expected for now.
Write-Host "`n[21] Audit policy (process creation)"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($a in $data[$code].AuditPol) {
        $short = ($a -split '\|raw=')[0]
        if ($a -match '\|on\|CmdLine=1') { Write-Host ("           {0,-12} {1}" -f $code, $short); continue }
        $hit++
        $sev = if ($a -match '\|OFF\|') { 'MED' } else { 'MED' }
        Add-Finding $sev 'audit_policy' $code $short
        Write-Host ("    [{0,-4}] {1,-12} {2}" -f $sev, $code, $short) -ForegroundColor Yellow
    }
}
if ($hit -eq 0) { Write-Host "    all enabled" -ForegroundColor Green }

# ------------------------------------------------- [22] Defender exclusions
# Observed pattern:
#   Add-MpPreference -ExclusionPath @($env:UserProfile, $env:ProgramData)
#                    -ExclusionExtension '.exe'
# so ProgramData / profile / extension exclusions are treated as HIGH.
# 운영 환경에서 승인한 Defender 예외(경로·프로세스)를 아래에 정규식으로 추가한다.
# 승인 목록에 없는 예외는 [22] 에서 보고된다.
$exclOk = @(
    'PATH\|C:\\Program Files\\Microsoft SQL Server'
    'PATH\|C:\\Program Files\\nodejs'
    'PROC\|node\.exe|PROC\|sqlservr\.exe'
) -join '|'

Write-Host "`n[22] Defender exclusions"
$hit = 0
foreach ($code in $data.Keys | Sort-Object) {
    foreach ($e in $data[$code].Exclusions) {
        if ($e -match '^UNAVAILABLE') {
            Write-Host ("           {0,-12} {1}" -f $code, $e) -ForegroundColor DarkGray
            continue
        }
        if ($e -match $exclOk) { continue }
        $hit++
        $sev = if ($e -match 'ProgramData|systemprofile|UserProfile|Users\\|^EXT\|') { 'HIGH' } else { 'MED' }
        Add-Finding $sev 'defender_exclusion' $code $e
        Write-Host ("    [{0,-4}] {1,-12} {2}" -f $sev, $code, $e) -ForegroundColor $(if($sev -eq 'HIGH'){'Red'}else{'Yellow'})
    }
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ----------------------------------------------------- [12][13] monthly only
if ($Monthly) {

    Write-Host "`n[12] Security posture"

    # ---- approved security exceptions ----
    # Deliberate settings, not oversights. When turning one on would break
    # vendor software or legacy clients, it can be accepted here and
    # downgraded to LOW: still written to the CSV and printed here, but
    # only counted in the telegram message instead of listed there.
    # Listed per server on purpose - a NEW server with the same setting
    # must still appear as MED so that someone decides about it.
    $secApproved = @{
        # 예) 'APPSRV1' = @('SMB signing not required')   # 서버 코드 = 검토 후 승인한 항목
    }
    foreach ($code in $data.Keys | Sort-Object) {
        $s = $data[$code].Security
        if (-not $s) { continue }
        $bad = @()
        if ($s.WdigestUseLogonCred -eq 1) { $bad += 'WDigest stores plaintext creds' }
        if ($s.UacEnabled -eq 0)          { $bad += 'UAC disabled' }
        if ($s.Smb1Actual -eq $true)      { $bad += 'SMBv1 enabled' }
        if ($s.RdpNla -eq 0)              { $bad += 'RDP NLA off' }
        if ($null -eq $s.LsaRunAsPPL -or $s.LsaRunAsPPL -eq 0) { $bad += 'LSA protection off' }
        if ($s.SmbServerSigning -ne 1)    { $bad += 'SMB signing not required' }

        if ($bad.Count -gt 0) {
            foreach ($b in $bad) {
                $sev = if ($b -match 'WDigest|SMBv1|NLA') { 'HIGH' } else { 'MED' }
                if ($secApproved[$code] -contains $b) { $sev = 'LOW' }
                Add-Finding $sev 'security_setting' $code $b
                Write-Host ("    [{0,-4}] {1,-12} {2}" -f $sev, $code, $b) -ForegroundColor $(if($sev -eq 'HIGH'){'Red'}else{'Yellow'})
            }
        } else {
            Write-Host ("           {0,-12} ok" -f $code)
        }
    }

    Write-Host "`n[13] Patch level"
    foreach ($code in $data.Keys | Sort-Object) {
        $p = $data[$code].Patch
        if (-not $p -or $p -eq 'unknown') { Write-Host ("           {0,-12} unknown" -f $code); continue }
        $parts = $p -split '\|'
        $age = [int]((Get-Date) - [datetime]$parts[1]).TotalDays
        if ($age -gt 365) {
            Add-Finding 'MED' 'patch_stale' $code ("{0} / {1} ({2} days)" -f $parts[0], $parts[1], $age)
            Write-Host ("    [MED ] {0,-12} {1}  {2}  ({3} days)" -f $code, $parts[0], $parts[1], $age) -ForegroundColor Yellow
        } else {
            Write-Host ("           {0,-12} {1}  {2}" -f $code, $parts[0], $parts[1])
        }
    }
}

# ------------------------------------------------------------- coverage note
Write-Host "`n[*] Coverage"
Write-Host ("    checked   {0} / {1}" -f $data.Count, $targets.Count)
if ($unreached.Count -gt 0) {
    Write-Host ("    NOT CHECKED: {0}" -f ($unreached -join ', ')) -ForegroundColor Red
}

# ----------------------------------------------------------------- summary
Write-Host "`n$line"
$high = @($findings | Where-Object Severity -eq 'HIGH').Count
$med  = @($findings | Where-Object Severity -eq 'MED').Count
$low  = @($findings | Where-Object Severity -eq 'LOW').Count
Write-Host ("  RESULT   HIGH={0}   MED={1}   approved={2}   unreached={3}" -f $high, $med, $low, $unreached.Count)
Write-Host $line

$out = (Join-Path $PSScriptRoot 'audit')
if (-not (Test-Path $out)) { New-Item -ItemType Directory -Path $out -Force | Out-Null }

# Keep the last 60 audit files (about a year of weekly runs) and drop the rest.
# 2026-10-19: this block used to sit above, before $out existed, so it threw
# on every run and the try/catch hid it. Nothing was ever cleaned.
try {
    $stale = Get-ChildItem $out -Filter '*.csv' -ErrorAction SilentlyContinue |
             Sort-Object LastWriteTime -Descending | Select-Object -Skip 60
    if ($stale) {
        $stale | Remove-Item -Force -ErrorAction SilentlyContinue
        Write-Host ("  cleaned {0} old audit files" -f $stale.Count)
    }
} catch {}
$tag = if ($Monthly) { 'monthly' } else { 'weekly' }
$file = Join-Path $out ("live_{0}_{1}.csv" -f $tag, (Get-Date -Format 'yyyyMMdd_HHmm'))
$findings | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
Write-Host ("`n  saved -> {0}" -f $file)

# ----------------------------------------------------------------- telegram
# Group by category so a 400-line hosts finding does not flood the message.
if ($Telegram) {
    $envFile = Join-Path $here '.env'
    if (Test-Path $envFile) {
        $emap = @{}
        Get-Content $envFile | ForEach-Object {
            if ($_ -match '^\s*([^#=]+)=(.*)$') { $emap[$Matches[1].Trim()] = $Matches[2].Trim() }
        }
        $token = $emap['TELEGRAM_BOT_TOKEN']; $chat = $emap['TELEGRAM_CHAT_ID']
        if ($token -and $chat) {
            $icon  = if ($high -gt 0) { [char]0xD83D + [char]0xDD34 } else { [char]0xD83D + [char]0xDFE2 }
            $label = if ($Monthly) { -join [char[]](0xC6D4,0xAC04,0xC810,0xAC80) }
                     else          { -join [char[]](0xC8FC,0xAC04,0xC810,0xAC80) }

            $lines = New-Object System.Collections.ArrayList
            foreach ($g in ($findings | Where-Object Severity -ne 'LOW' | Group-Object Category | Sort-Object Count -Descending)) {
                $sev  = ($g.Group | Select-Object -First 1).Severity
                $srvs = ($g.Group | ForEach-Object { $_.Server } | Sort-Object -Unique) -join ', '
                [void]$lines.Add(("[{0}] {1}  {2}" -f $sev, $g.Name, $g.Count))
                [void]$lines.Add(("    -> {0}" -f $srvs))
                # Show details only when the finding count is small enough to read.
                if ($g.Count -le 5) {
                    foreach ($d in ($g.Group | Group-Object Detail)) {
                        [void]$lines.Add(("      {0}" -f $d.Name))
                    }
                }
            }
            $cov = "checked {0}/{1}" -f $data.Count, $targets.Count
            if ($low -gt 0) { $cov += (" / approved exceptions {0}" -f $low) }
            if ($unreached.Count -gt 0) { $cov += (" / NOT CHECKED: {0}" -f ($unreached -join ', ')) }

            $body = "{0} [{1}] HIGH={2} MED={3}`n{4}`n`n{5}" -f `
                    $icon, $label, $high, $med, $cov, ($lines -join "`n")
            if ($body.Length -gt 3800) { $body = $body.Substring(0, 3800) + "`n... (truncated, see CSV)" }

            try {
                Invoke-RestMethod -Method Post -Uri "https://api.telegram.org/bot$token/sendMessage" `
                    -Body @{ chat_id = $chat; text = $body } | Out-Null
                Write-Host "  telegram sent"
            } catch {
                Write-Host ("  telegram FAILED: {0}" -f $_.Exception.Message) -ForegroundColor Red
            }
        }
    }
}

Write-Host ""
Add-Content -LiteralPath "$PSScriptRoot\audit-live.log" -Value ("{0}  audit-live done ({1}), HIGH {2} MED {3} unreached {4}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $(if ($Monthly) { "monthly" } else { "live" }), $high, $med, $unreached.Count) -Encoding UTF8
