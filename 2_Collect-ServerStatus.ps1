<#
    2_Collect-ServerStatus.ps1  (Step 1 - collect server status + capture baseline)
    ------------------------------------------------------------------
    What it does:
      1) Collect status from each server in one round trip
         (CPU/mem/disk/uptime/processes/admin group/listening ports/services/scheduled tasks)
      2) Store into SQLite (metrics time-series + baseline snapshot + processes/tasks)
      3) If a baseline already exists, diff current vs baseline and record
         added/removed into baseline_change  <- rules/alerts read this later
      4) Print a human-readable summary line

    2026-09-22 parallel collection:
      - Remote collection runs as one Invoke-Command -AsJob per server, all
        at once. Results are then written to the DB one server at a time,
        because SQLite does not handle concurrent writers. A slow or dead
        server no longer holds up the others; it times out on its own
        (config CollectTimeoutSec, default 300).
      - DB writes for one server share one connection and one transaction
        instead of opening a new connection for every row.
      - Sync-Baseline writes only the delta (added / removed rows) instead of
        deleting and re-inserting the whole baseline every cycle. The stored
        result is the same. Comparison stays case-insensitive as before.
      - The timing line at the end shows collect vs write seconds, and each
        server line shows its own remote seconds, so a slow box is visible.
      - -Sequential falls back to the old one-by-one remote collection.
      Before: normal cycle ~2 min, heavy cycle ~5 min (2026-09-22 run-cycle.log)
      After : normal 22s, heavy 63s (collect + write)

    2026-09-22 current-snapshot tables:
      - proc_current / task_current hold only the latest snapshot per server
        (about a thousand rows each) and are replaced every cycle. Rule
        evaluation reads these instead of scanning the history tables.
        MAX(ts) over 2.2M processes rows took ~0.5s and ran 48 times per
        evaluation - about 27 of its 35 seconds.
      - processes history is now written on heavy cycles only (every 10 min).
        Nothing reads it except the retention purge; it is kept for incident
        investigation, where 10-minute snapshots are enough. With the
        1-minute cycle it would otherwise have grown about 4x.
      - A snapshot is only replaced when the new one is non-empty, so a
        failed Get-ScheduledTask does not wipe task_current and silently
        resolve task alerts. Same behaviour as before, where an empty cycle
        simply left the previous MAX(ts) snapshot in place.

    2026-09-23 path normalisation:
      - Chrome updater folders (GoogleUpdater_..._<pid>_<random>) were the only
        new_exec_path alerts left after OnlyFirstSeen. Whole folder is now
        collapsed to GoogleUpdater_{ID}. The Chrome version in the installer
        file name is deliberately left alone, so a version upgrade still shows
        up once.

    2026-09-28 path normalisation (Defender definition updates):
      - AM_Delta_Patch_<version>.exe and mpam-d_bd_<version>.exe get a new file
        name with every definition update, so each server produced one or two
        new_exec_path alerts a day - about 100 of the 143 alerts in the week
        of 2026-09-21. Versions are collapsed to {VER}.
      - The Defender TEMP folder GUID carries no braces and is sometimes glued
        to a suffix (<GUID>MpCommU), so the braced-GUID rule above misses it.
        Handled separately.
      - This only affects exec_path (4688 events). The temp_path_exec rule
        reads running processes and needs its own AllowPathMatch entry.

    2026-09-29 path normalisation (Chrome / Edge updaters):
      - Google<pid>_<random> unpack folders and the EdgeUpdate version folder
        (plus the version inside MicrosoftEdgeUpdateSetup_X86_<ver>.exe) were
        the alerts left after the 09-28 round. Collapsed to {ID} / {VER}.
      - Changing a normalisation rule costs one alert per item: the new
        collapsed form is itself a path never seen before. It baselines on the
        first occurrence and stays quiet afterwards.

    2026-10-12 log folder health:
      - config.psd1 LogPaths ("<label>|<path>" or "<label>|<path>|<pattern>",
        default pattern access-*.log) feeds the log_age table. A log that
        quietly stops being written breaks every later investigation and
        nothing was watching it.
      - Judged by YESTERDAY'S DATED FILE, not by the newest LastWriteTime:
        pm2-logrotate rewrites every file in the folder at midnight, so all
        timestamps read 00:00:01 and stop moving while the log is still in
        use. Yesterday's file existing and being non-empty is the real proof.
      - age_min = -1 means folder missing, no file for yesterday, or empty.

    2026-10-15 sec_event.src_ip:
      - Security 4625/4720/4732 now carry the source IP in its own column,
        taken from the event XML (IpAddress). The message text is capped at
        300 chars and the network block sits past that cap, so the address
        was being discarded - the one field threat-feed matching needs.
      - Loopback and '-' are stored as empty, so a non-empty src_ip always
        means a real remote address.

    NOTE: keep this file pure ASCII. The collect block is sent to remote
    servers as-is and non-ASCII text there gets mangled.

    Requires:  Install-Module PSSQLite -Scope CurrentUser
    Examples:
      .\2_Collect-ServerStatus.ps1 -Local        # collect THIS PC first (no WinRM)
      .\2_Collect-ServerStatus.ps1               # collect all servers in parallel
      .\2_Collect-ServerStatus.ps1 -Sequential   # old behaviour, one by one
#>
param(
    [string]$ConfigPath = "$PSScriptRoot\config.psd1",
    [switch]$Local,
    [switch]$Sequential
)

# ---- setup --------------------------------------------------------------
Import-Module PSSQLite -ErrorAction Stop

$cfg = Import-PowerShellDataFile -Path $ConfigPath
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent $ConfigPath) $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준
# 복제 노드끼리 맺는 TCP 포트 (config.psd1 ServiceNames.ReplicationPort, 없으면 25000)
$replPort = 25000
if ($cfg.ServiceNames -and $cfg.ServiceNames.ReplicationPort) { $replPort = [int]$cfg.ServiceNames.ReplicationPort }

# 2026-12-02: our own servers addresses, used to drop 4624 rows that are
# nothing but backup traffic between them. Built from the same Servers
# list the collector connects with, so there is no second list to keep
# in step with this one.
$ourHosts = @($cfg.Servers | ForEach-Object { "$($_.Host)" } | Where-Object { $_ })
$dbDir = Split-Path -Parent $cfg.DbPath
if (-not (Test-Path $dbDir)) { New-Item -ItemType Directory -Path $dbDir -Force | Out-Null }
$db = $cfg.DbPath

$cred = $null
if (-not $Local -and (Test-Path $cfg.CredentialPath)) { $cred = Import-Clixml $cfg.CredentialPath }

# ---- DB schema (create if missing) -------------------------------------
$schema = @"
CREATE TABLE IF NOT EXISTS servers(
  code TEXT PRIMARY KEY, name TEXT, host TEXT);
CREATE TABLE IF NOT EXISTS metrics(
  ts TEXT, server TEXT, cpu REAL, mem REAL, disk_max REAL,
  disk_detail TEXT, uptime_sec INTEGER, heartbeat_ok INTEGER, commit_pct REAL);
CREATE TABLE IF NOT EXISTS baseline(
  server TEXT, kind TEXT, item_key TEXT, seen_ts TEXT,
  PRIMARY KEY(server, kind, item_key));
CREATE TABLE IF NOT EXISTS baseline_change(
  ts TEXT, server TEXT, kind TEXT, change TEXT, item_key TEXT);
CREATE TABLE IF NOT EXISTS processes(
  ts TEXT, server TEXT, name TEXT, pid INTEGER, path TEXT, ppid INTEGER);
CREATE TABLE IF NOT EXISTS file_signature(
  server TEXT, path TEXT, status TEXT, subject TEXT, checked_ts TEXT,
  PRIMARY KEY(server, path));
CREATE TABLE IF NOT EXISTS defender_status(
  server TEXT, ts TEXT, running TEXT, rtp INTEGER,
  sig_version TEXT, sig_age INTEGER,
  PRIMARY KEY(server));
CREATE TABLE IF NOT EXISTS seclog_status(
  server TEXT, ts TEXT, pct INTEGER, oldest TEXT,
  log_mode TEXT, max_mb INTEGER,
  PRIMARY KEY(server));
CREATE TABLE IF NOT EXISTS replication_status(
  server TEXT, ts TEXT, peers INTEGER,
  PRIMARY KEY(server));
CREATE TABLE IF NOT EXISTS cert_status(
  server TEXT, ts TEXT, subject TEXT, days_left INTEGER,
  PRIMARY KEY(server));
CREATE TABLE IF NOT EXISTS tasks(
  ts TEXT, server TEXT, name TEXT, path TEXT, last_run TEXT,
  last_result INTEGER, next_run TEXT);
CREATE TABLE IF NOT EXISTS sec_event(
  server TEXT, log TEXT, event_id INTEGER, ts TEXT, message TEXT, src_ip TEXT,
  PRIMARY KEY(server, log, event_id, ts));  
CREATE TABLE IF NOT EXISTS run_log(
  ts TEXT, server TEXT, ok INTEGER, message TEXT);
CREATE TABLE IF NOT EXISTS backup_age(
  server TEXT, target TEXT, age_min INTEGER, ts TEXT,
  PRIMARY KEY(server, target));
CREATE TABLE IF NOT EXISTS log_age(
  server TEXT, target TEXT, age_min INTEGER, newest TEXT, ts TEXT,
  PRIMARY KEY(server, target));
CREATE TABLE IF NOT EXISTS net_probe(
  ts TEXT, name TEXT, host TEXT, ok INTEGER, rtt_ms INTEGER);
CREATE TABLE IF NOT EXISTS collect_state(
  k TEXT PRIMARY KEY, v TEXT);  
CREATE TABLE IF NOT EXISTS proc_current(
  server TEXT, name TEXT, pid INTEGER, path TEXT, ppid INTEGER, ts TEXT);
CREATE INDEX IF NOT EXISTS ix_proc_current_server ON proc_current(server);
CREATE TABLE IF NOT EXISTS task_current(
  server TEXT, name TEXT, path TEXT, last_run TEXT,
  last_result INTEGER, next_run TEXT, ts TEXT);
CREATE INDEX IF NOT EXISTS ix_task_current_server ON task_current(server);
"@
Invoke-SqliteQuery -DataSource $db -Query $schema | Out-Null

$fsCols = (Invoke-SqliteQuery -DataSource $db -Query "PRAGMA table_info(file_signature)").name
if ($fsCols -notcontains 'hidden') {
    try { Invoke-SqliteQuery -DataSource $db -Query "ALTER TABLE file_signature ADD COLUMN hidden INTEGER" | Out-Null } catch {}
}

$seCols = (Invoke-SqliteQuery -DataSource $db -Query "PRAGMA table_info(sec_event)").name
if ($seCols -notcontains 'src_ip') {
    try { Invoke-SqliteQuery -DataSource $db -Query "ALTER TABLE sec_event ADD COLUMN src_ip TEXT" | Out-Null } catch {}
    try { Invoke-SqliteQuery -DataSource $db -Query "CREATE INDEX IF NOT EXISTS ix_sec_event_srcip ON sec_event(src_ip)" | Out-Null } catch {}
}

$rsCols = (Invoke-SqliteQuery -DataSource $db -Query "PRAGMA table_info(replication_status)").name
if ($rsCols -notcontains 'mtime') {
    try { Invoke-SqliteQuery -DataSource $db -Query "ALTER TABLE replication_status ADD COLUMN mtime TEXT" | Out-Null } catch {}
}

# ---- remote collection block (one round trip) --------------------------
$collectBlock = {
    param($KnownPaths, $BackupRoots, $DoHeavy, $LogRoots, $ReplPort)

    $os  = Get-CimInstance Win32_OperatingSystem

    $cpu = $null
    try {
        $c = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
        if ($c) { $cpu = [math]::Round(100 - $c.PercentIdleTime, 0) }
    } catch { }
    if ($null -eq $cpu -or $cpu -lt 0 -or $cpu -gt 100) {
        $cpu = [math]::Round(((Get-CimInstance Win32_Processor |
                Measure-Object -Property LoadPercentage -Average).Average), 0)
    }

    $mem = [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) /
            $os.TotalVisibleMemorySize * 100, 1)
    $uptime = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds

    # Commit charge, as a percent of the commit limit. Physical memory alone
    # misses a leak on a host that is paging: the standby server reads 95%
    # physical while the number that actually predicts a stall is committed
    # memory against the limit. Both values are already on the $os object
    # fetched above, so this costs no extra call.
    $commitPct = -1
    if ($os.TotalVirtualMemorySize -gt 0) {
        $commitPct = [math]::Round(($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) /
                $os.TotalVirtualMemorySize * 100, 1)
    }

    $disks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
        [pscustomobject]@{ Drive = $_.DeviceID
            UsedPct = if ($_.Size) { [math]::Round(($_.Size - $_.FreeSpace) / $_.Size * 100, 1) } else { 0 } }
    }

    $admins = @()
    $adminDetail = @()
    try {
        $grpMem = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
        $admins = @($grpMem | Select-Object -ExpandProperty Name)
        foreach ($m in $grpMem) {
            $leaf = ($m.Name -split '\\')[-1]
            $en = $null
            try { $en = (Get-LocalUser -Name $leaf -ErrorAction Stop).Enabled } catch {}
            if ($null -ne $en -and -not $en) { $adminDetail += "$($m.Name)|disabled" }
        }
    } catch { $admins = @('<no-permission>') }

    $ports = @()
    try {
        $ports = @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
            ForEach-Object {
                $pid3 = $_.OwningProcess
                $pn = ''
                try {
                    $pr3 = Get-Process -Id $pid3 -ErrorAction Stop
                    $pn = $pr3.ProcessName
                    if ($pr3.Path) { $pn = "$($pr3.ProcessName)($($pr3.Path))" }
                } catch {}
                "$($_.LocalAddress):$($_.LocalPort)|$pn"
            } | Sort-Object -Unique)
    } catch {}

    $fwRules = @()
    if ($DoHeavy) {
        try {
            $fwRules = @(Get-NetFirewallRule -Enabled True -Action Allow -ErrorAction Stop |
                Where-Object { $_.Direction -eq 'Inbound' } |
                ForEach-Object {
                    $pf = $null
                    try { $pf = $_ | Get-NetFirewallPortFilter -ErrorAction Stop } catch {}
                    $lp = if ($pf -and $pf.LocalPort) { ($pf.LocalPort -join ',') } else { 'any' }
                    $pr = if ($pf -and $pf.Protocol) { $pf.Protocol } else { 'any' }
                    "$($_.DisplayName)|$pr|$lp"
                } | Sort-Object -Unique)
        } catch {}
    }

    $removable = @()
    try {
        $removable = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" -ErrorAction Stop |
            ForEach-Object { "$($_.DeviceID)|$($_.VolumeName)|$($_.Size)" })
    } catch {}

    $procs = Get-CimInstance Win32_Process |
        Select-Object Name, ProcessId, ExecutablePath, ParentProcessId

    # conhost always has a parent - the console owner. A parentless one is the
    # shape a self-restarting watcher takes: it respawns its service in seconds
    # and killing it crashed the box (0x000000EF). Nothing else flagged it.
    $orphanConhost = @()
    try {
        $pidSet = @{}
        foreach ($p in $procs) { $pidSet[[int]$p.ProcessId] = $true }
        foreach ($p in $procs) {
            if ($p.Name -ne 'conhost.exe') { continue }
            if ([int]$p.ParentProcessId -eq 0) { continue }
            if (-not $pidSet.ContainsKey([int]$p.ParentProcessId)) {
                $orphanConhost += "PID $($p.ProcessId) (ppid $($p.ParentProcessId))"
            }
        }
    } catch {}

    # Recording every 4688 would be 20,000+ rows a day per server. The unique
    # executable path is what matters - 42 on CRMSRV1, 139 on EMR1 over 24h.
    # A name that never ran here before is worth a look even when it matches
    # no known-bad pattern - unknown names are the common case.
    # Heavy cycles only (every 10 min), 2h window so nothing slips through.
    $execPaths = @()
    if ($DoHeavy) {
        try {
            $execPaths = @(Get-WinEvent -FilterHashtable @{
                    LogName='Security'; Id=4688; StartTime=(Get-Date).AddHours(-2)
                } -ErrorAction Stop | ForEach-Object {
                    $x = [xml]$_.ToXml()
                    $p = ($x.Event.EventData.Data | Where-Object { $_.Name -eq 'NewProcessName' }).'#text'
                    if (-not $p) { return }
                    # Installers and updaters use paths that change every run -
                    # a GUID folder, a random temp name, a version number. Left
                    # raw they are new forever. Collapse them to a stable form.
                    $p = $p -replace '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}', '{GUID}'
                    $p = $p -replace '(?i)\\Platform\\[\d.\-]+\\', '\Platform\{VER}\'
                    $p = $p -replace '(?i)[A-Z0-9_]+\.tmp\\', '{TMP}\'
                    $p = $p -replace '(?i)\\Application\\[\d.]+\\', '\Application\{VER}\'
                    $p = $p -replace '(?i)MicrosoftEdge_X64_[\d._]+\.exe', 'MicrosoftEdge_X64_{VER}.exe'
                    # Chrome updater unpacks into Program Files under a folder
                    # whose name carries a pid and a random number, e.g.
                    # GoogleUpdater_chrome_Unpacker_BeginUnzipping21480_1888245733.
                    # Collapse the whole folder; matching the digits alone fails
                    # because they are glued to the word before them.
                    $p = $p -replace '(?i)\\GoogleUpdater_[^\\]+\\', '\GoogleUpdater_{ID}\'
                    # Defender definition updates, new file name every day:
                    #   ...\Download\Install\AM_Delta_Patch_1.459.301.0.exe
                    #   ...\TEMP\<GUID>MpCommU\mpam-d_bd_1.459.343.0.exe
                    # The TEMP GUID has no braces and may be glued to a suffix
                    # (MpCommU), so the braced-GUID rule above does not catch it.
                    # 2026-10-15: SystemTemp has the same shape. 09-28 only
                    # wrote \TEMP\, so C:\Windows\SystemTemp\<GUID>\ was missed
                    # and showed up as a new path on every Defender platform
                    # swap. Capture the folder name itself so its original
                    # casing (Temp / TEMP / SystemTemp) is preserved.
                    $p = $p -replace '(?i)\\([A-Za-z]*Temp)\\[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}[A-Za-z]*\\', '\$1\{GUID}\'
                    $p = $p -replace '(?i)\\AM_Delta_Patch_[\d.]+\.exe$', '\AM_Delta_Patch_{VER}.exe'
                    $p = $p -replace '(?i)\\mpam-[a-z]+(_[a-z]+)?_[\d.]+\.exe$', '\mpam-{VER}.exe'
                    # Chrome and Edge updaters, found 2026-09-29:
                    #   \Google<pid>_<random>\bin\updater.exe
                    #   \EdgeUpdate\1.3.273.21\...  and  ..._X86_1.3.273.21.exe
                    $p = $p -replace '(?i)[\\]Google\d+_\d+[\\]', '\Google{ID}\'
                    $p = $p -replace '(?i)\\EdgeUpdate\\[\d.]+\\', '\EdgeUpdate\{VER}\'
                    # 2026-10-13: the installed-version folder, left alone on
                    # 09-29 so a Chrome upgrade would still show up once. It
                    # fired 3x in one day instead (156.0.8067.3, 157.0.8089.0),
                    # and GoogleUpdater_{ID} already reports the upgrade, so
                    # this one is collapsed too.
                    $p = $p -replace '(?i)\\GoogleUpdater\\[\d.]+\\', '\GoogleUpdater\{VER}\'
                    $p = $p -replace '(?i)MicrosoftEdgeUpdateSetup_[A-Z0-9]+_[\d.]+\.exe', 'MicrosoftEdgeUpdateSetup_{VER}.exe'
                    # 2026-10-29: the version in the installer file name, left alone on
                    # 09-23 for the same reason the version folder was. Ten alerts in two
                    # weeks (155.0.8059.79 .. 156.0.8078.73) and nothing to act on, so it
                    # goes the same way. An upgrade still shows via GoogleUpdater_{ID}.
                    $p = $p -replace '(?i)\\[\d.]+_chrome_installer', '\{VER}_chrome_installer'
                    $p
                } | Where-Object { $_ } | Sort-Object -Unique)
        } catch {}
    }

    $outbound = @()

    # 2026-11-20: listening ports, used to tell the direction of a connection.
    # If our end of the connection is a port we listen on, the other side
    # came to us; otherwise we went out. No guessing from port numbers.
    $listenPorts = @{}
    try {
        Get-NetTCPConnection -State Listen -ErrorAction Stop |
            ForEach-Object { $listenPorts[[int]$_.LocalPort] = $true }
    } catch {}

    try {
        $outbound = @(Get-NetTCPConnection -State Established -ErrorAction Stop |
            Where-Object {
                $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0|169\.254\.)' -and
                $_.RemoteAddress -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' -and
                $_.RemoteAddress -notmatch '^(220\.85\.109\.|112\.169\.8\.)'
            } |
            ForEach-Object {
                $pid2 = $_.OwningProcess
                $pname = ''
                try {
                    $pr = Get-Process -Id $pid2 -ErrorAction Stop
                    $pname = $pr.ProcessName
                    if ($pr.Path) { $pname = "$($pr.ProcessName)($($pr.Path))" }
                } catch {}
                $rport = $_.RemotePort
                if ($rport -gt 10000 -and $rport -ne 10343) { $rport = 'dyn' }
                # in  = they connected to a port we serve
                # out = we connected to them
                $dir = 'out'
                if ($listenPorts.ContainsKey([int]$_.LocalPort)) { $dir = 'in' }
                "$($_.RemoteAddress):$rport|$pname|$dir"
            } | Where-Object {
                $_ -notmatch '\|(devenv|ServiceHub|Microsoft\.ServiceHub|PerfWatson2|Ssms|chrome|msedge|iexplore|tomcat9|MsgService|MsgSend|MsgControl)' -and
                # The key now ends with |in or |out, so the end anchor must allow it.
                # Without this, every svchost connection comes back into the data.
                $_ -notmatch '\|svchost\(C:\\Windows\\[Ss]ystem32\\svchost\.exe\)(\|(in|out))?$'
            } | Sort-Object -Unique)
    } catch {}

    $sigs = @()
    if ($DoHeavy) {
        $known = @{}
        if ($KnownPaths) { foreach ($k in $KnownPaths) { $known[$k] = $true } }
        $newPaths = @($procs | Where-Object { $_.ExecutablePath } |
            ForEach-Object { $_.ExecutablePath } | Sort-Object -Unique |
            Where-Object { -not $known.ContainsKey($_) })
        foreach ($p in $newPaths) {
            $st = 'Unknown'; $sub = ''; $hid = 0
            try {
                $s = Get-AuthenticodeSignature -FilePath $p -ErrorAction Stop
                $st = "$($s.Status)"
                if ($s.SignerCertificate) { $sub = "$($s.SignerCertificate.Subject)" }
            } catch { $st = 'Error' }
            try {
                $fi = Get-Item -LiteralPath $p -Force -ErrorAction Stop
                if ($fi.Attributes -band [IO.FileAttributes]::Hidden) { $hid = 1 }
                $dir = Split-Path $p -Parent
                if ($dir) {
                    $di = Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
                    if ($di -and ($di.Attributes -band [IO.FileAttributes]::Hidden)) { $hid = 1 }
                }
            } catch {}
            $sigs += [pscustomobject]@{ Path = $p; Status = $st; Subject = $sub; Hidden = $hid }
        }
    }

    # file_signature is a cache - known paths are never re-checked, so a file
    # that ran once stays there forever and keeps firing unsigned_binary long
    # after it is gone. Report which cached paths no longer exist so the
    # collector can prune them. Heavy cycles only; this walks every known path.
    $gonePaths = @()
    if ($DoHeavy -and $KnownPaths) {
        foreach ($k in $KnownPaths) {
            if (-not (Test-Path -LiteralPath $k -ErrorAction SilentlyContinue)) { $gonePaths += $k }
        }
    }
    $secEvents = @()
    try {
        $since = (Get-Date).AddMinutes(-30)
        $secEvents = @(Get-WinEvent -FilterHashtable @{
                LogName   = 'Microsoft-Windows-Windows Defender/Operational'
                # 1116/1117 are the actual malware detections - without them a
                # real find goes unnoticed. 5001/5010/5012 cover tampering.
                # 1116/1117 detections / 5001/5010/5012/1013 tampering
                # 1005/2001/2003/3002 mean the engine is not working properly -
                # signatures stale or scans failing is a silent failure mode.
                Id        = 1005, 1006, 1015, 1116, 1117, 2001, 2003, 3002, 5001, 5007, 5010, 5012, 1013
                StartTime = $since
            } -ErrorAction Stop | ForEach-Object {
                # 1013 fires daily as routine housekeeping - SYSTEM purging
                # detection history older than 15 days. Only keep it when the
                # actor is not SYSTEM, which is what tampering would look like.
                if ($_.Id -eq 1013 -and $_.Message -match 'NT AUTHORITY\\SYSTEM') { return }
                [pscustomobject]@{
                    Log = 'Defender'
                    Id  = $_.Id
                    Ts  = $_.TimeCreated.ToString('s')
                    # Message can be null or malformed when the provider
                    # resource DLL is missing - calling .Length on it throws
                    # and the surrounding try/catch swallows the whole batch,
                    # so one bad event loses every event from that server.
                    # Compress first, then measure. Using the raw Message length
                    # after collapsing whitespace asks for more characters than
                    # remain and Substring throws - one bad event killed every
                    # event from that server (2026-09-11).
                    Msg = $(
                        $m = if ($_.Message) { $_.Message -replace '\s+',' ' } else { "EventId $($_.Id)" }
                        if ($m.Length -gt 300) { $m.Substring(0,300) } else { $m }
                    )
                }
            })
    } catch {}

    try {
        $sinceSec = (Get-Date).AddMinutes(-30)
        $secEvents += @(Get-WinEvent -FilterHashtable @{
                LogName   = 'Security'
                Id        = 4624, 4625, 4720, 4732
                StartTime = $sinceSec
            } -ErrorAction Stop | ForEach-Object {
                # Source IP is pulled from the event XML, not the message.
                # In a 4625 the network block sits near the end of the text and
                # the 300-char cap cuts it off, so the one field that matters
                # for threat-feed matching was being thrown away (2026-10-15).
                # '-' and '::1' are not addresses; keep them out.
                $srcIp = ''
                $logonTy = ''
                try {
                    $xd = ([xml]$_.ToXml()).Event.EventData.Data
                    $v = ($xd | Where-Object { $_.Name -eq 'IpAddress' }).'#text'
                    if ($v -and $v -ne '-' -and $v -ne '::1' -and $v -ne '127.0.0.1') { $srcIp = "$v" }
                    $logonTy = "$(($xd | Where-Object { $_.Name -eq 'LogonType' }).'#text')"
                } catch {}

                # 4624 only. RFC private / loopback / link-local addresses are dropped
                # here because that is true everywhere and needs nothing passed into
                # this remote block. A 4624 with no usable address left is a local or
                # service logon and is skipped outright. The other three event ids keep
                # their old handling on purpose - see the patcher header.
                if ($_.Id -eq 4624) {
                    if (-not $srcIp -or $srcIp -eq '0.0.0.0' -or $srcIp -eq 'LOCAL' -or
                        $srcIp -like 'fe80:*' -or
                        $srcIp -match '^(10|127)\.' -or
                        $srcIp -match '^192\.168\.' -or
                        $srcIp -match '^172\.(1[6-9]|2[0-9]|3[01])\.' -or
                        $srcIp -match '^169\.254\.' -or
                        $srcIp -match '^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.') { return }
                }
                [pscustomobject]@{
                    Log = 'Security'
                    Id  = $_.Id
                    Ts  = $_.TimeCreated.ToString('s')
                    SrcIp = $srcIp
                    # Compress first, then measure - see the Defender block above.
                    Msg = $(
                        $m = if ($_.Message) { $_.Message -replace '\s+',' ' } else { "EventId $($_.Id)" }
                        # The logon type is what tells a console unlock from a network logon,
                        # and it sits past the 300-character cap in the message text.
                        if ($_.Id -eq 4624 -and $logonTy) { $m = "type=$logonTy | " + $m }
                        if ($m.Length -gt 300) { $m.Substring(0,300) } else { $m }
                    )
                }
            })
    } catch {}

    # 4688 is far too noisy to store wholesale - 15,000 events in 14 hours on
    # one server. Filter at collection time: keep only command lines matching
    # common attacker tooling AND that we never run ourselves, so a
    # hit means something. sc / net / bcdedit / Add-MpPreference are left out
    # deliberately - we use those during maintenance.
    try {
        $susPat = 'certutil(\.exe)?\s+.*(-urlcache|-decode|-f\s+-split)' +
                  '|powershell(\.exe)?\s+.*\s-e(nc|ncoded)' +
                  '|reg(\.exe)?\s+add\s+.*Image File Execution Options.*Debugger' +
                  '|(wget|curl)(\.exe)?\s+.*\s-o\s' +
                  '|vssadmin\s+delete\s+shadows' +
                  '|wmic\s+shadowcopy\s+delete'
        $since88 = (Get-Date).AddMinutes(-30)
        $secEvents += @(Get-WinEvent -FilterHashtable @{
                LogName = 'Security'; Id = 4688; StartTime = $since88
            } -ErrorAction Stop | ForEach-Object {
                $x = [xml]$_.ToXml(); $d = $x.Event.EventData.Data
                $cl = ($d | Where-Object { $_.Name -eq 'CommandLine' }).'#text'
                if (-not $cl -or $cl -notmatch $susPat) { return }
                [pscustomobject]@{
                    Log = 'Security'
                    Id  = 4688
                    Ts  = $_.TimeCreated.ToString('s')
                    Msg = $(
                        $m = $cl -replace '\s+',' '
                        if ($m.Length -gt 300) { $m.Substring(0,300) } else { $m }
                    )
                }
            })
    } catch {}

    $backupAge = @()
    if ($DoHeavy) {
        try {
            if ($BackupRoots) {
                foreach ($root in $BackupRoots) {
                    Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
                        Where-Object { $_.Name -match '\[' } |
                        ForEach-Object {
                            # Age comes from the newest backup FILE, not the folder entry.
                            # The backup product touches retired folders for catalog work, so the folder
                            # timestamp keeps moving long after the last real backup - four
                            # targets read as healthy for two months that way (2026-11-06).
                            $newest = Get-ChildItem -LiteralPath $_.FullName -Recurse -File -ErrorAction SilentlyContinue |
                                Sort-Object LastWriteTime -Descending | Select-Object -First 1
                            $stamp = if ($newest) { $newest.LastWriteTime } else { $_.LastWriteTime }
                            $mins = [int]((Get-Date) - $stamp).TotalMinutes
                            $backupAge += "$($_.Name.Split('[')[0])|$mins"
                        }
                }
                # 2026-12-04: a root with no bracketed subfolder is itself the
                # target. The loop above only sees "<server>[GUID]" folders,
                # which is the backup box layout. A production server keeps its
                # own backup files straight in one folder, so adding such a path
                # to BackupPaths used to produce no row and no error - it simply
                # looked healthy forever.
                foreach ($root in $BackupRoots) {
                    $subs = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
                              Where-Object { $_.Name -match '\[' })
                    if ($subs.Count -gt 0) { continue }
                    $label = Split-Path -Leaf $root
                    if ([string]::IsNullOrWhiteSpace($label)) { $label = "$root" }
                    $newest = $null
                    if (Test-Path -LiteralPath $root) {
                        $newest = Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue |
                            Sort-Object LastWriteTime -Descending | Select-Object -First 1
                    }
                    if ($newest) {
                        $backupAge += "$label|$([int]((Get-Date) - $newest.LastWriteTime).TotalMinutes)"
                    }
                    else {
                        # Missing folder, or a folder with no file in it. Reported
                        # as a year old rather than skipped: a configured target
                        # that produces nothing must not read as healthy.
                        $backupAge += "$label|525600"
                    }
                }
            }
        } catch {}
    }

    # Application log folders (config.psd1 LogPaths), value "<label>|<path>"
    # or "<label>|<path>|<filename pattern>" (default access-*.log).
    #
    # Rotated logs cannot be judged by LastWriteTime: pm2-logrotate rewrites
    # every file in the folder at midnight, so all of them carry 00:00:01 and
    # the timestamp stops moving even while the log is being written to
    # (2026-10-12: access.log was 0 bytes and still "today"). What actually
    # proves the log is alive is that yesterday's dated file exists and is
    # not empty. That is what gets collected here.
    #   age_min  = hours since yesterday's file, in minutes (rotation lag)
    #   -1       = folder missing, or no dated file for yesterday
    #   newest   = "<file name> <size>B"
    $logAge = @()
    if ($LogRoots) {
        foreach ($lr in $LogRoots) {
            $label = "$lr"
            try {
                $parts = "$lr" -split '\|'
                $label = $parts[0]
                $path  = if ($parts.Count -gt 1) { $parts[1] } else { $parts[0] }
                $pat   = if ($parts.Count -gt 2) { $parts[2] } else { 'access-*.log' }

                $y    = (Get-Date).AddDays(-1)
                $want = $pat -replace '\*', $y.ToString('yyyy-MM-dd')
                $f    = Get-ChildItem -LiteralPath $path -Filter $want -File -ErrorAction Stop |
                        Select-Object -First 1

                if ($f -and $f.Length -gt 0) {
                    $mins = [int]((Get-Date) - $f.LastWriteTime).TotalMinutes
                    if ($mins -lt 0) { $mins = 0 }
                    $logAge += "$label|$mins|$($f.Name) $($f.Length)B"
                } elseif ($f) {
                    $logAge += "$label|-1|$($f.Name) 0B(empty)"
                } else {
                    $logAge += "$label|-1|no file for $($y.ToString('yyyy-MM-dd'))"
                }
            } catch {
                $logAge += "$label|-1|<folder missing>"
            }
        }
    }

    $svc = Get-Service | Select-Object Name, Status

    $svcPath = @()
    try {
        $svcPath = @(Get-CimInstance Win32_Service -ErrorAction Stop |
            Where-Object { $_.PathName } |
            ForEach-Object { "$($_.Name)|$($_.StartName)|$($_.PathName)" })
    } catch {}
    # ---- hosts / IFEO / disabled core services ---------------------------
    # Blackholing AV vendor domains via hosts and disabling Windows Update
    # binaries via IFEO Debugger are both common tampering techniques that
    # other rules do not see, so they are baselined here.
    $hostsEntries = @()
    try {
        $hp = "$env:SystemRoot\System32\drivers\etc\hosts"
        if (Test-Path $hp) {
            $hostsEntries = @(Get-Content $hp -ErrorAction Stop |
                Where-Object { $_ -match '^\s*[0-9a-fA-F:.]+\s+\S' -and $_ -notmatch '^\s*#' } |
                ForEach-Object { ($_ -replace '\s+', ' ').Trim() })
        }
    } catch {}

    $ifeoDbg = @()
    # Enumeration must not stop at an unreadable subkey. With -ErrorAction Stop
    # the pipeline threw partway and catch{} swallowed it, leaving only the
    # first 2 entries on three servers.
    try {
        Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue |
            ForEach-Object {
                $dbg = (Get-ItemProperty $_.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger
                if ($dbg) { $ifeoDbg += "$($_.PSChildName)|$dbg" }
            }
    } catch {}

    $svcDisabled = @()
    try {
        $svcDisabled = @(Get-CimInstance Win32_Service -Filter "StartMode='Disabled'" -ErrorAction Stop |
            ForEach-Object { $_.Name })
        # Kernel drivers are not in Win32_Service. WdNisDrv was set to
        # Disabled on CRMSRV1 by a Defender platform update (09-18, 10-14,
        # 10-28) and nothing noticed, because the baseline could not see
        # it. Only ten drivers are disabled on a server, so folding them
        # into the same list costs almost nothing.
        $svcDisabled += @(Get-CimInstance Win32_SystemDriver -Filter "StartMode='Disabled'" -ErrorAction SilentlyContinue |
            ForEach-Object { $_.Name })
        $svcDisabled = @($svcDisabled | Sort-Object -Unique)
    } catch {}

    # Defender exclusions. Malware runs Add-MpPreference to exclude
    # ProgramData and .exe, so a new exclusion is itself an indicator.
    $mpExcl = @()
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        foreach ($x in $mp.ExclusionPath)      { $mpExcl += "PATH|$x" }
        foreach ($x in $mp.ExclusionProcess)   { $mpExcl += "PROC|$x" }
        foreach ($x in $mp.ExclusionExtension) { $mpExcl += "EXT|$x" }
    } catch {}

    # Security log fills fast once 4688 is enabled - once it wraps, the
    # 4688 trail is gone for good.
    # Retention mode matters as much as size. A log set to Circular drops the
    # oldest records silently, which also pushes the oldest timestamp FORWARD
    # and so shrinks the "days since archive" figure the rule watches - the
    # loss hides itself. AutoBackup seals a full log instead. All eight are on
    # AutoBackup today; collecting the mode is what makes a change visible.
    $secLogPct = -1
    $secLogOldest = ''
    $secLogMode = ''
    $secLogMaxMb = -1
    try {
        $sl = Get-WinEvent -ListLog Security -ErrorAction Stop
        $secLogMode = "$($sl.LogMode)"
        if ($sl.MaximumSizeInBytes -gt 0) {
            $secLogPct = [int]($sl.FileSize / $sl.MaximumSizeInBytes * 100)
            $secLogMaxMb = [int]($sl.MaximumSizeInBytes / 1MB)
        }
        $o = Get-WinEvent -LogName Security -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue
        if ($o) { $secLogOldest = $o.TimeCreated.ToString('s') }
    } catch {}

    # LSA packages and print monitors both load DLLs as SYSTEM at boot and
    # antivirus rarely flags them. The lists are tiny and never change on a
    # healthy server, so any addition is worth looking at.
    $autoload = @()
    try {
        $lsaK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        foreach ($n in 'Authentication Packages','Security Packages','Notification Packages') {
            $v = (Get-ItemProperty $lsaK -Name $n -ErrorAction SilentlyContinue).$n
            foreach ($one in @($v)) {
                if ($one -and "$one".Trim() -and "$one" -ne '""') { $autoload += "LSA|$n|$one" }
            }
        }
    } catch {}
    try {
        Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue |
            ForEach-Object {
                $drv = (Get-ItemProperty $_.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver
                if ($drv) { $autoload += "PRINTMON|$($_.PSChildName)|$drv" }
            }
    } catch {}

    # Defender running state. defender_tampered is event based, so it only
    # catches the moment protection is switched off - an engine that is
    # already dead stays invisible. That is why two years passed unnoticed.
    $mpStat = $null
    try {
        $ms = Get-MpComputerStatus -ErrorAction Stop
        $mpStat = [pscustomobject]@{
            Running = "$($ms.AMRunningMode)"
            Rtp     = [int][bool]$ms.RealTimeProtectionEnabled
            SigVer  = "$($ms.AntivirusSignatureVersion)"
            SigAge  = [int]$ms.AntivirusSignatureAge
        }
    } catch {
        $mpStat = [pscustomobject]@{ Running = 'Unavailable'; Rtp = 0; SigVer = ''; SigAge = -1 }
    }


    # Replication sessions. The replication engine running is not the same as
    # data flowing - the engine can be up on both nodes while the replica has
    # zero sessions, meaning replication is stopped.
    # Count peer sessions only; loopback and the manager console do not count.
    # The port comes from config.psd1 ServiceNames.ReplicationPort.
    if (-not $ReplPort) { $ReplPort = 25000 }
    $replPeers = 0
    try {
        $replPeers = @(Get-NetTCPConnection -State Established -ErrorAction Stop |
            Where-Object {
                ($_.LocalPort -eq $ReplPort -or $_.RemotePort -eq $ReplPort) -and
                $_.RemoteAddress -ne $_.LocalAddress -and
                $_.RemoteAddress -notmatch '^(127\.|REPLACE_WITH_REPL_MANAGER_IP$)'   # 복제 관리 콘솔 PC 주소(점은 \. 로)
            }).Count
    } catch {}

    # Service IPs float between the primary and standby. When one moves, the
    # program traffic moves with it - knowing which box holds it right now is
    # how we notice a failover happened at all.
    $svcIps = @()
    try {
        # Keep this ASCII - the file must stay pure ASCII or notepad mangles it.
        $watch = @{
            '10.0.10.11' = 'CRM'
            '10.0.10.12' = 'EMR'
            '10.0.10.13' = 'EXAM'
        }
        $mine = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                  Select-Object -ExpandProperty IPAddress)
        foreach ($k in $watch.Keys) { if ($mine -contains $k) { $svcIps += "$($watch[$k])|$k" } }
    } catch {}


    # TLS certificate expiry on the IIS 443 binding. win-acme renews at 30 days
    # left; if that fails the site stops serving HTTPS. The task reporting 0 is
    # not enough - only the actual NotAfter tells us whether it worked.
    $certDays = -1
    $certSubj = ''
    try {
        Import-Module WebAdministration -ErrorAction Stop
        $tp = (Get-ChildItem IIS:\SslBindings -ErrorAction Stop |
               Where-Object { $_.Port -eq 443 } | Select-Object -First 1).Thumbprint
        if ($tp) {
            foreach ($st in 'WebHosting','My') {
                $c = Get-ChildItem "Cert:\LocalMachine\$st" -ErrorAction SilentlyContinue |
                     Where-Object Thumbprint -eq $tp | Select-Object -First 1
                if ($c) {
                    $certDays = [int](($c.NotAfter) - (Get-Date)).TotalDays
                    $certSubj = "$($c.Subject)"
                    break
                }
            }
        }
    } catch {}

    # Replication freshness. Replication-port sessions only tell us the manager
    # console is attached - they say nothing about data flowing. Comparing a
    # busy folder's mtime between master and replica does.
    # A replication engine can be up and listening while the replica is far
    # behind, so the folder time is the only reliable signal.
    $replMtime = ''
    try {
        $rp = 'REPLACE_WITH_REPLICATED_FOLDER'   # 복제되는 업무 폴더(마스터·복제본 양쪽에 같은 경로)
        if (Test-Path $rp) { $replMtime = (Get-Item $rp).LastWriteTime.ToString('s') }
    } catch {}

    $tasks = @()
    if ($DoHeavy) {
        try {
            $tasks = Get-ScheduledTask -ErrorAction Stop |
                Where-Object { $_.State -ne 'Disabled' } | ForEach-Object {
                    $i = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
                    # Who a task runs as and what it launches matter as much
                    # as its name. Repointing an existing task to a new binary
                    # or to SYSTEM leaves the name untouched.
                    $ex = ''
                    try { $ex = (@($_.Actions | ForEach-Object { $_.Execute }) -join ';') } catch {}
                    # Same normalisation exec_path uses. A Defender platform
                    # update rewrites the version folder of MpCmdRun.exe, so
                    # all Defender tasks looked new every month (24 alerts on
                    # 6 servers in the 2026-10-19 week). Name, path and user
                    # are left untouched, so repointing a task still alerts.
                    $ex = $ex -replace '(?i)\\Platform\\[\d.\-]+\\', '\Platform\{VER}\'
                    $usr = ''
                    try { $usr = "$($_.Principal.UserId)" } catch {}
                    [pscustomobject]@{ Name = $_.TaskName; Path = $_.TaskPath
                        User = $usr; Exec = $ex
                        Last = $i.LastRunTime; Result = $i.LastTaskResult; Next = $i.NextRunTime }
                }
        } catch {}
    }

    [pscustomobject]@{
        Cpu = $cpu; Mem = $mem; UptimeSec = $uptime; Disks = $disks
        Admins = $admins; AdminDetail = $adminDetail; Ports = $ports; FwRules = $fwRules
        Removable = $removable; Outbound = $outbound; Procs = $procs; Services = $svc
        ServicePaths = $svcPath; Tasks = $tasks; Sigs = $sigs; SecEvents = $secEvents
        GonePaths = $gonePaths
        BackupAge = $backupAge
        LogAge = $logAge
        HostsEntries = $hostsEntries; IfeoDbg = $ifeoDbg; SvcDisabled = $svcDisabled
        MpExclusions = $mpExcl; MpStatus = $mpStat; OrphanConhost = $orphanConhost
        ReplPeers = $replPeers; ReplMtime = $replMtime; SvcIps = $svcIps
        CertDays = $certDays; CertSubject = $certSubj
        SecLogPct = $secLogPct; SecLogOldest = $secLogOldest
        SecLogMode = $secLogMode; SecLogMaxMb = $secLogMaxMb; CommitPct = $commitPct
        Autoload = $autoload
        ExecPaths = $execPaths
    }
}
# ---- baseline compare + update helper ----------------------------------
# The old version deleted every baseline row for this server+kind and
# re-inserted all of them every cycle, even with no change - several hundred
# rows per kind (services, service paths, ports ...) times 17 kinds times 8
# servers. Now only the delta is written. The end state is identical:
# baseline = current set, seen_ts = now for every row.
# Comparison stays case-insensitive, same as the old -notcontains, so a path
# that only changed case is not recorded as removed+added.
# Pass -Conn to reuse the caller's connection; otherwise one is opened here.
function Sync-Baseline {
    param($Db, $Server, $Kind, [string[]]$Current, $Now, $Conn)

    $own = $false
    if (-not $Conn) { $Conn = New-SQLiteConnection -DataSource $Db; $own = $true }
    try {
        $prev = Invoke-SqliteQuery -SQLiteConnection $Conn `
            -Query "SELECT item_key FROM baseline WHERE server=@s AND kind=@k" `
            -SqlParameters @{ s = $Server; k = $Kind }

        $prevSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($x in @($prev | Select-Object -ExpandProperty item_key)) { if ($null -ne $x) { [void]$prevSet.Add([string]$x) } }
        $curSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($x in @($Current)) { if ($x) { [void]$curSet.Add([string]$x) } }

        $isFirst = ($prevSet.Count -eq 0)
        $changes = 0

        $tx = $Conn.BeginTransaction()
        try {
            foreach ($a in $curSet) {
                if ($prevSet.Contains($a)) { continue }
                if (-not $isFirst) {
                    Invoke-SqliteQuery -SQLiteConnection $Conn -Query "INSERT INTO baseline_change VALUES(@t,@s,@k,'added',@i)" `
                        -SqlParameters @{ t = $Now; s = $Server; k = $Kind; i = $a } | Out-Null
                    $changes++
                }
                Invoke-SqliteQuery -SQLiteConnection $Conn -Query "INSERT OR IGNORE INTO baseline VALUES(@s,@k,@i,@t)" `
                    -SqlParameters @{ s = $Server; k = $Kind; i = $a; t = $Now } | Out-Null
            }
            foreach ($r in $prevSet) {
                if ($curSet.Contains($r)) { continue }
                Invoke-SqliteQuery -SQLiteConnection $Conn -Query "INSERT INTO baseline_change VALUES(@t,@s,@k,'removed',@i)" `
                    -SqlParameters @{ t = $Now; s = $Server; k = $Kind; i = $r } | Out-Null
                $changes++
                Invoke-SqliteQuery -SQLiteConnection $Conn -Query "DELETE FROM baseline WHERE server=@s AND kind=@k AND item_key=@i" `
                    -SqlParameters @{ s = $Server; k = $Kind; i = $r } | Out-Null
            }
            # one statement instead of one per row
            Invoke-SqliteQuery -SQLiteConnection $Conn -Query "UPDATE baseline SET seen_ts=@t WHERE server=@s AND kind=@k" `
                -SqlParameters @{ t = $Now; s = $Server; k = $Kind } | Out-Null
            $tx.Commit()
        } catch {
            $tx.Rollback()
            throw
        }
    }
    finally {
        if ($own) { $Conn.Close(); $Conn.Dispose() }
    }

    return @{ First = $isFirst; Changes = $changes }
}
# ---- heavy-collection gate ---------------------------------------------
# 2026-12-04: 10 -> 20. Collect in a heavy cycle had grown to ~105s # against a 120s period, so a heavy cycle overran and swallowed the # next one - 145 overruns and ~81 lost cycles a day. Doubling the gap # halves that while the real fix is built: split the heavy work across # servers, a few per cycle, instead of all eight at once. # # Checked first: none of the six heavy blocks assumes a 10-minute gap. # 4688 uses a 2h window; firewall rules, signatures, gone paths, backup # age and scheduled tasks are all point-in-time reads. # The cost: scheduled-task state can now be up to 20 minutes old, so an # automation-check alert can be that much later.
$heavyIntervalMin = 20
$doHeavy = $true
try {
    $lastHeavy = (Invoke-SqliteQuery -DataSource $db -Query "SELECT v FROM collect_state WHERE k='last_heavy'").v
    if ($lastHeavy) {
        $mins = ((Get-Date) - [datetime]$lastHeavy).TotalMinutes
        if ($mins -lt $heavyIntervalMin) { $doHeavy = $false }
    }
} catch {}
if ($doHeavy) {
    Invoke-SqliteQuery -DataSource $db -Query "INSERT OR REPLACE INTO collect_state VALUES('last_heavy',@t)" `
        -SqlParameters @{ t = (Get-Date).ToString('s') } | Out-Null
}
Write-Host ("heavy collection: {0}" -f $(if ($doHeavy) { 'YES' } else { 'skip' })) -ForegroundColor DarkGray
# ---- target list --------------------------------------------------------
$targets = if ($Local) {
    @([pscustomobject]@{ Name = "$env:COMPUTERNAME (local)"; Code = $env:COMPUTERNAME; Host = 'localhost' })
} else { $cfg.Servers | ForEach-Object { [pscustomobject]$_ } }

$mode = if ($Local) { 'local' } elseif ($Sequential) { 'sequential' } else { 'parallel' }
$timeoutSec = 300
if ($cfg.CollectTimeoutSec) { $timeoutSec = [int]$cfg.CollectTimeoutSec }

Write-Host ""
Write-Host "=== collect start ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) - targets $(@($targets).Count) / $mode ==="
Write-Host ""

# results[code] = @{ Data = <collected object>; Error = <message>; Sec = <remote seconds> }
$results = @{}

# ---- phase 0: register servers and build per-server arguments ----------
# Each server needs its own KnownPaths (file_signature cache) and backup
# roots, so arguments are prepared here before any remote call starts.
$argMap = @{}
foreach ($t in $targets) {
    try {
        Invoke-SqliteQuery -DataSource $db -Query "INSERT OR REPLACE INTO servers VALUES(@c,@n,@h)" `
            -SqlParameters @{ c = $t.Code; n = $t.Name; h = $t.Host } | Out-Null
        $kp = @((Invoke-SqliteQuery -DataSource $db `
            -Query "SELECT path FROM file_signature WHERE server=@s" `
            -SqlParameters @{ s = $t.Code }) | Select-Object -ExpandProperty path)
        $br = @()
        if ($cfg.BackupPaths -and $cfg.BackupPaths[$t.Code]) { $br = @($cfg.BackupPaths[$t.Code]) }
        $lr = @()
        if ($cfg.LogPaths -and $cfg.LogPaths[$t.Code]) { $lr = @($cfg.LogPaths[$t.Code]) }
        $argMap[$t.Code] = @{ Known = $kp; Backup = $br; Logs = $lr }
    } catch {
        $results[$t.Code] = @{ Error = "prepare failed: $($_.Exception.Message)"; Sec = 0 }
    }
}

# ---- phase 1: remote collection -----------------------------------------
$swCollect = [Diagnostics.Stopwatch]::StartNew()

if ($Local -or $Sequential) {
    foreach ($t in $targets) {
        if ($results.ContainsKey($t.Code)) { continue }
        $a  = $argMap[$t.Code]
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            if ($Local) {
                $d = & $collectBlock $a.Known $a.Backup $doHeavy $a.Logs $replPort
            } else {
                $p = @{ ComputerName = $t.Host; ScriptBlock = $collectBlock
                        ArgumentList = @($a.Known, $a.Backup, $doHeavy, $a.Logs, $replPort); ErrorAction = 'Stop' }
                if ($cred) { $p.Credential = $cred }
                $d = Invoke-Command @p
            }
            $results[$t.Code] = @{ Data = $d; Sec = [int]$sw.Elapsed.TotalSeconds }
        } catch {
            $results[$t.Code] = @{ Error = $_.Exception.Message; Sec = [int]$sw.Elapsed.TotalSeconds }
        }
    }
}
else {
    # One job per server so each gets its own ArgumentList. Remote jobs run
    # in the remote session, not as local child processes, so this is cheap.
    $jobMap = @{}
    foreach ($t in $targets) {
        if ($results.ContainsKey($t.Code)) { continue }
        $a = $argMap[$t.Code]
        $p = @{ ComputerName = $t.Host; ScriptBlock = $collectBlock
                ArgumentList = @($a.Known, $a.Backup, $doHeavy, $a.Logs, $replPort)
                AsJob = $true; JobName = "collect_$($t.Code)" }
        if ($cred) { $p.Credential = $cred }
        try { $jobMap[$t.Code] = Invoke-Command @p }
        catch { $results[$t.Code] = @{ Error = $_.Exception.Message; Sec = 0 } }
    }

    try {
        if ($jobMap.Count -gt 0) { Wait-Job -Job @($jobMap.Values) -Timeout $timeoutSec | Out-Null }

        foreach ($code in @($jobMap.Keys)) {
            $job = $jobMap[$code]
            $cj  = $job.ChildJobs | Select-Object -First 1
            $sec = 0
            if ($cj -and $cj.PSBeginTime -and $cj.PSEndTime) {
                $sec = [int]($cj.PSEndTime - $cj.PSBeginTime).TotalSeconds
            }
            if ($job.State -eq 'Running' -or $job.State -eq 'NotStarted') {
                Stop-Job -Job $job -ErrorAction SilentlyContinue
                $results[$code] = @{ Error = "timeout after ${timeoutSec}s"; Sec = $timeoutSec }
                continue
            }
            try {
                # -ErrorAction Stop keeps the old behaviour: a remote error
                # fails that server, exactly like Invoke-Command -ErrorAction Stop.
                $d = Receive-Job -Job $job -ErrorAction Stop
                $results[$code] = @{ Data = $d; Sec = $sec }
            } catch {
                $results[$code] = @{ Error = $_.Exception.Message; Sec = $sec }
            }
        }
    }
    finally {
        foreach ($job in $jobMap.Values) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}
$swCollect.Stop()

# ---- phase 2: write results, one server at a time -----------------------
# One connection for the whole phase. Row inserts for a server go into one
# transaction instead of opening a new connection per row (processes alone
# were 100-180 connections per server per cycle). Sync-Baseline reuses the
# same connection and runs its own transaction after ours is committed.
$swWrite = [Diagnostics.Stopwatch]::StartNew()
$wconn = New-SQLiteConnection -DataSource $db
try {
foreach ($t in $targets) {
    $now = (Get-Date).ToString('s')
    $res = $results[$t.Code]
    try {
        if (-not $res)    { throw "no result" }
        if ($res.Error)   { throw $res.Error }
        $d = $res.Data

        $diskMax    = ($d.Disks | Measure-Object -Property UsedPct -Maximum).Maximum
        $diskDetail = ($d.Disks | ForEach-Object { "$($_.Drive)$($_.UsedPct)%" }) -join ' '

        $tx = $wconn.BeginTransaction()
        try {
            Invoke-SqliteQuery -SQLiteConnection $wconn -Query @"
INSERT INTO metrics(ts,server,cpu,mem,disk_max,disk_detail,uptime_sec,heartbeat_ok,commit_pct)
VALUES(@t,@s,@cpu,@mem,@dmax,@ddet,@up,1,@cm)
"@ -SqlParameters @{ t = $now; s = $t.Code; cpu = [double]$d.Cpu; mem = [double]$d.Mem
                dmax = [double]$diskMax; ddet = $diskDetail; up = [int]$d.UptimeSec; cm = $(if ($null -ne $d.CommitPct) { [double]$d.CommitPct } else { -1 }) } | Out-Null

            # current snapshot - what rule evaluation reads, every cycle
            if (@($d.Procs).Count -gt 0) {
                Invoke-SqliteQuery -SQLiteConnection $wconn -Query "DELETE FROM proc_current WHERE server=@s" `
                    -SqlParameters @{ s = $t.Code } | Out-Null
                foreach ($pr in $d.Procs) {
                    Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT INTO proc_current VALUES(@s,@n,@p,@path,@pp,@t)" `
                        -SqlParameters @{ s = $t.Code; n = $pr.Name; p = [int]$pr.ProcessId
                            path = [string]$pr.ExecutablePath; pp = [int]$pr.ParentProcessId; t = $now } | Out-Null
                }
            }
            # history - heavy cycles only (every 10 min), for investigation
            if ($doHeavy) {
                foreach ($pr in $d.Procs) {
                    Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT INTO processes VALUES(@t,@s,@n,@p,@path,@pp)" `
                        -SqlParameters @{ t = $now; s = $t.Code; n = $pr.Name; p = [int]$pr.ProcessId
                            path = [string]$pr.ExecutablePath; pp = [int]$pr.ParentProcessId } | Out-Null
                }
            }
            foreach ($sg in $d.Sigs) {
                Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT OR REPLACE INTO file_signature VALUES(@s,@p,@st,@sub,@t,@h)" `
                    -SqlParameters @{ s = $t.Code; p = [string]$sg.Path; st = [string]$sg.Status
                        sub = [string]$sg.Subject; t = $now; h = [int]$sg.Hidden } | Out-Null
            }
            foreach ($gp in $d.GonePaths) {
                Invoke-SqliteQuery -SQLiteConnection $wconn -Query "DELETE FROM file_signature WHERE server=@s AND path=@p" `
                    -SqlParameters @{ s = $t.Code; p = [string]$gp } | Out-Null
            }
            foreach ($ev in $d.SecEvents) {
                # 2026-12-02: drop 4624 rows coming from our own servers - the backup
                # agents talking to BACKUPSRV over the public server block. Measured
                # that day: 100 rows an hour, no alert value. Exact address match and
                # not the /24, so an address inside our block that is not a known
                # server is still stored.
                if ([int]$ev.Id -eq 4624 -and $ourHosts -contains [string]$ev.SrcIp) { continue }
                # Column list is explicit: src_ip was added later, so a
                # positional INSERT would not line up on an existing database.
                Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT OR IGNORE INTO sec_event(server,log,event_id,ts,message,src_ip) VALUES(@s,@l,@i,@t,@m,@ip)" `
                    -SqlParameters @{ s = $t.Code; l = $ev.Log; i = [int]$ev.Id
                        t = $ev.Ts; m = [string]$ev.Msg; ip = [string]$ev.SrcIp } | Out-Null
            }
            foreach ($ba in $d.BackupAge) {
                $parts = $ba -split '\|'
                Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT OR REPLACE INTO backup_age VALUES(@s,@tg,@a,@t)" `
                    -SqlParameters @{ s = $t.Code; tg = $parts[0]; a = [int]$parts[1]; t = $now } | Out-Null
            }
            foreach ($la in $d.LogAge) {
                $lp = $la -split '\|'
                Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT OR REPLACE INTO log_age VALUES(@s,@tg,@a,@n,@t)" `
                    -SqlParameters @{ s = $t.Code; tg = $lp[0]; a = [int]$lp[1]; n = [string]$lp[2]; t = $now } | Out-Null
            }
            foreach ($tk in $d.Tasks) {
                Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT INTO tasks VALUES(@t,@s,@n,@p,@lr,@res,@nr)" `
                    -SqlParameters @{ t = $now; s = $t.Code; n = $tk.Name; p = $tk.Path
                        lr = [string]$tk.Last; res = [int64]$tk.Result; nr = [string]$tk.Next } | Out-Null
            }
            # Tasks are only collected on heavy cycles. Replace the current
            # snapshot only when this cycle actually brought tasks back.
            if ($doHeavy -and @($d.Tasks).Count -gt 0) {
                Invoke-SqliteQuery -SQLiteConnection $wconn -Query "DELETE FROM task_current WHERE server=@s" `
                    -SqlParameters @{ s = $t.Code } | Out-Null
                foreach ($tk in $d.Tasks) {
                    Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT INTO task_current VALUES(@s,@n,@p,@lr,@res,@nr,@t)" `
                        -SqlParameters @{ s = $t.Code; n = $tk.Name; p = $tk.Path
                            lr = [string]$tk.Last; res = [int64]$tk.Result; nr = [string]$tk.Next; t = $now } | Out-Null
                }
            }
            $tx.Commit()
        } catch {
            $tx.Rollback()
            throw
        }

        $rAdmin = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'admin_member' -Current $d.Admins -Now $now
        $rAdmD  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'admin_disabled' -Current $d.AdminDetail -Now $now
        $rPort  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'listen_port'  -Current $d.Ports  -Now $now
        $rRem   = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'removable' -Current $d.Removable -Now $now
        $rOut   = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'outbound'     -Current $d.Outbound -Now $now
        $svcRun = @($d.Services | Where-Object { "$($_.Status)" -eq 'Running' -or [int]$_.Status -eq 4 } | ForEach-Object { $_.Name })
        $svcAll = @($d.Services | ForEach-Object { $_.Name })
        $rSvc   = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'service'           -Current $svcRun -Now $now
        $rSvcI  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'service_installed' -Current $svcAll -Now $now
        $rSvcP  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'service_path' -Current $d.ServicePaths -Now $now
        $rHosts = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'hosts_entry'   -Current $d.HostsEntries -Now $now
        $rIfeo  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'ifeo_debugger' -Current $d.IfeoDbg      -Now $now
        $rSvcD  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'service_disabled' -Current $d.SvcDisabled -Now $now
        $rMpEx  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'defender_exclusion' -Current $d.MpExclusions -Now $now
        $rSvcIp = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'service_ip' -Current $d.SvcIps -Now $now
        $rAuto  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'autoload' -Current $d.Autoload -Now $now
        if ($doHeavy) {
            $rExec = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'exec_path' -Current $d.ExecPaths -Now $now
        }
        $rOrph  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'orphan_conhost' -Current $d.OrphanConhost -Now $now
        if ($d.MpStatus) {
            Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT OR REPLACE INTO defender_status VALUES(@s,@t,@r,@p,@v,@a)" `
                -SqlParameters @{ s = $t.Code; t = $now; r = [string]$d.MpStatus.Running
                    p = [int]$d.MpStatus.Rtp; v = [string]$d.MpStatus.SigVer; a = [int]$d.MpStatus.SigAge } | Out-Null
        }
        if ($null -ne $d.ReplPeers) {
            Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT OR REPLACE INTO replication_status(server,ts,peers,mtime) VALUES(@s,@t,@p,@m)" `
                -SqlParameters @{ s = $t.Code; t = $now; p = [int]$d.ReplPeers; m = [string]$d.ReplMtime } | Out-Null
        }
        # Name alone misses a task being repointed to a new binary or flipped
        # to SYSTEM. Keep the account and the executable in the key.
        $taskKeys = @($d.Tasks | ForEach-Object { "$($_.Path)$($_.Name)|$($_.User)|$($_.Exec)" })
        if ($null -ne $d.CertDays -and [int]$d.CertDays -ge 0) {
            Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT OR REPLACE INTO cert_status VALUES(@s,@t,@sub,@d)" `
                -SqlParameters @{ s = $t.Code; t = $now; sub = [string]$d.CertSubject; d = [int]$d.CertDays } | Out-Null
        }
        if ($null -ne $d.SecLogPct -and [int]$d.SecLogPct -ge 0) {
            Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT OR REPLACE INTO seclog_status(server,ts,pct,oldest,log_mode,max_mb) VALUES(@s,@t,@p,@o,@lm,@mx)" `
                -SqlParameters @{ s = $t.Code; t = $now; p = [int]$d.SecLogPct; o = [string]$d.SecLogOldest; lm = [string]$d.SecLogMode; mx = $(if ($null -ne $d.SecLogMaxMb) { [int]$d.SecLogMaxMb } else { -1 }) } | Out-Null
        }

        if ($doHeavy) {
            $rFw    = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'fw_rule'    -Current $d.FwRules -Now $now
            $rTask  = Sync-Baseline -Db $db -Conn $wconn -Server $t.Code -Kind 'sched_task' -Current $taskKeys  -Now $now
        } else {
            $rFw   = @{ Changes = 0 }
            $rTask = @{ Changes = 0 }
        }

        $chgTotal = $rAdmin.Changes + $rAdmD.Changes + $rPort.Changes + $rFw.Changes +
                    $rRem.Changes + $rOut.Changes + $rSvc.Changes + $rSvcI.Changes +
                    $rSvcP.Changes + $rTask.Changes
        $baseNote = if ($rAdmin.First) { 'baseline first-capture' } elseif ($chgTotal -gt 0) { "changes $chgTotal" } else { 'no change' }

        $upDays = [math]::Floor($d.UptimeSec / 86400)
        $upHrs  = [math]::Floor(($d.UptimeSec % 86400) / 3600)
        $diskColor = if ($diskMax -ge $cfg.DiskWarnPercent) { 'Yellow' } else { 'Gray' }
        Write-Host ("{0,-20} CPU {1,3}%  MEM {2,4}%  " -f $t.Name, $d.Cpu, $d.Mem) -NoNewline
        Write-Host ("DISK {0}  " -f $diskDetail) -ForegroundColor $diskColor -NoNewline
        Write-Host ("UP {0}d{1}h  proc {2}  " -f $upDays, $upHrs, $d.Procs.Count) -NoNewline
        Write-Host ("[{0}]" -f $baseNote) -ForegroundColor Cyan -NoNewline
        Write-Host ("  {0}s" -f $res.Sec) -ForegroundColor DarkGray

        Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT INTO run_log VALUES(@t,@s,1,@m)" `
            -SqlParameters @{ t = $now; s = $t.Code; m = $baseNote } | Out-Null
    }
    catch {
        Write-Host ("{0,-20} COLLECT FAILED -> {1}" -f $t.Name, $_.Exception.Message) -ForegroundColor Red
        try {
            Invoke-SqliteQuery -SQLiteConnection $wconn -Query "INSERT INTO run_log VALUES(@t,@s,0,@m)" `
                -SqlParameters @{ t = $now; s = $t.Code; m = $_.Exception.Message } | Out-Null
        } catch {}
    }
}
}
finally {
    $wconn.Close()
    $wconn.Dispose()
}
$swWrite.Stop()
Write-Host ("timing: collect {0}s ({1}) / write {2}s" -f `
    [int]$swCollect.Elapsed.TotalSeconds, $mode, [int]$swWrite.Elapsed.TotalSeconds) -ForegroundColor DarkGray
# ---- network probe -------------------------------------------------------
if ($cfg.NetTargets) {
    $nowNet = (Get-Date).ToString('s')
        foreach ($nt in $cfg.NetTargets) {
        $ok = 0; $rtt = -1
        $port = 0
        if ($nt.Port) { $port = [int]$nt.Port }

        if ($port -gt 0) {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $c  = New-Object System.Net.Sockets.TcpClient
                $ar = $c.BeginConnect($nt.Host, $port, $null, $null)
                if ($ar.AsyncWaitHandle.WaitOne(3000, $false) -and $c.Connected) {
                    $ok = 1
                    $rtt = [int]$sw.ElapsedMilliseconds
                }
                $c.Close()
            } catch { }
            $sw.Stop()
        }
        else {
            try {
                $p = Test-Connection -ComputerName $nt.Host -Count 2 -ErrorAction Stop
                $ok = 1
                $rtt = [int](($p | Measure-Object -Property ResponseTime -Average).Average)
            } catch { }
        }

        Invoke-SqliteQuery -DataSource $db -Query "INSERT INTO net_probe VALUES(@t,@n,@h,@o,@r)" `
            -SqlParameters @{ t = $nowNet; n = $nt.Name; h = $nt.Host; o = $ok; r = $rtt } | Out-Null
        $mark = if ($ok) { "{0}ms" -f $rtt } else { 'DOWN' }
        Write-Host ("{0,-12} {1,-16} {2}" -f $nt.Name, $nt.Host, $mark) -ForegroundColor DarkGray
    }
}
# ---- retention ----------------------------------------------------------
# metrics is small (one row per server per cycle) so it can run every cycle.
$cut = (Get-Date).AddDays(-1 * $cfg.MetricsRetentionDays).ToString('s')
Invoke-SqliteQuery -DataSource $db -Query "DELETE FROM metrics WHERE ts < @c" -SqlParameters @{ c = $cut } | Out-Null

# processes and tasks are full snapshots taken every cycle - 100~170 rows per
# server each time. They grew to 7.4M and 2.9M rows (1.1GB) in two weeks.
# Current state lives in baseline, so seven days of history is enough.
# Once a day is plenty; deleting millions of rows every cycle would stall the
# collector. VACUUM is deliberately left out - it rewrites the whole file and
# must not run while collection is active. Do that by hand, monthly.
try {
    $doPurge = $true
    $lastPurge = (Invoke-SqliteQuery -DataSource $db -Query "SELECT v FROM collect_state WHERE k='last_purge'").v
    if ($lastPurge -and ((Get-Date) - [datetime]$lastPurge).TotalHours -lt 24) { $doPurge = $false }
    if ($doPurge) {
        $pcut = (Get-Date).AddDays(-7).ToString('s')
        Invoke-SqliteQuery -DataSource $db -Query "DELETE FROM processes WHERE ts < @c" -SqlParameters @{ c = $pcut } | Out-Null
        Invoke-SqliteQuery -DataSource $db -Query "DELETE FROM tasks     WHERE ts < @c" -SqlParameters @{ c = $pcut } | Out-Null

        # run_log and net_probe had no retention at all and had grown to 447k
        # and 265k rows since 2026-08. Only the newest rows are ever read: the
        # collect_failed rule takes the last 5 per server, and the net_probe
        # rule takes the single newest row - whose MAX(ts) subquery scanned the
        # whole table every cycle. Thirty days is far more than either needs.
        #
        # baseline_change is deliberately NOT purged here. OnlyFirstSeen looks
        # back over the entire history with no date limit (3_Evaluate line 240),
        # so deleting old rows would make every old item "first seen" again and
        # bring back the 531-alert week of 2026-09-21.
        $lcut = (Get-Date).AddDays(-30).ToString('s')
        Invoke-SqliteQuery -DataSource $db -Query "DELETE FROM run_log   WHERE ts < @c" -SqlParameters @{ c = $lcut } | Out-Null
        Invoke-SqliteQuery -DataSource $db -Query "DELETE FROM net_probe WHERE ts < @c" -SqlParameters @{ c = $lcut } | Out-Null

        # sec_event keeps logon events (4625 failures, 4624 successes). 4624 is
        # a success event and must not be left to grow without a bound.
        #
        # 180 days, not 30: security events are often needed as evidence long
        # after the fact, and 7_Update-ThreatFeed.ps1 joins sec_event against
        # the threat list with no date limit, so whatever is cut here is cut out
        # of that report as well. Shorten this only together with giving that
        # query a window.
        $scut = (Get-Date).AddDays(-180).ToString('s')
        Invoke-SqliteQuery -DataSource $db -Query "DELETE FROM sec_event WHERE ts < @c" -SqlParameters @{ c = $scut } | Out-Null
        Invoke-SqliteQuery -DataSource $db -Query "INSERT OR REPLACE INTO collect_state VALUES('last_purge',@t)" `
            -SqlParameters @{ t = (Get-Date).ToString('s') } | Out-Null
        Write-Host "purged processes/tasks (7d), run_log/net_probe (30d), sec_event (180d)" -ForegroundColor DarkGray
    }
} catch { Write-Host "purge failed: $($_.Exception.Message)" -ForegroundColor DarkYellow }

Write-Host ""
Write-Host "saved -> $db" -ForegroundColor Green
Write-Host "check recorded changes:" -ForegroundColor DarkGray
Write-Host "  Invoke-SqliteQuery -DataSource '$db' -Query 'SELECT * FROM baseline_change ORDER BY ts DESC LIMIT 20'" -ForegroundColor DarkGray
