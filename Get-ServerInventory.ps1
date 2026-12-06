<#
    Get-ServerInventory.ps1   (read-only)

    Collects what the asset register needs: OS, physical or virtual,
    memory, disks, SQL Server edition, and - on BACKUPSRV - the guests
    it hosts.

    Reads only. No service is touched, no setting is written, nothing
    is installed. Every call is a WMI/CIM query, a registry read, or
    Get-VM.

    How physical vs virtual is decided
      Win32_ComputerSystem Manufacturer/Model gives it away: a Hyper-V
      guest reports "Microsoft Corporation / Virtual Machine", VMware
      reports "VMware, Inc.". A guest also carries its host's name in
      HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters, so the
      host column is read rather than inferred.

    SQL Server comes from the registry (Setup key) rather than a
    connection - no login, no query against a live instance.

    Usage:
        .\Get-ServerInventory.ps1
        .\Get-ServerInventory.ps1 -Csv       # also write a CSV
#>
param(
    [string]$Dir = $PSScriptRoot,
    [switch]$Csv
)

$ErrorActionPreference = 'Continue'
if (-not $Dir) { $Dir = (Get-Location).Path }

$cfg  = Import-PowerShellDataFile -Path "$Dir\config.psd1"
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent "$Dir\config.psd1") $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준
$cred = Import-Clixml $cfg.CredentialPath

Write-Host ''
Write-Host ("  server inventory   {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'))
Write-Host '  read-only - nothing is changed'
Write-Host ('  ' + ('-' * 86))

$rows = @()

foreach ($t in $cfg.Servers) {
    try {
        $r = Invoke-Command -ComputerName $t.Host -Credential $cred -ErrorAction Stop -ScriptBlock {
            $cs = Get-CimInstance Win32_ComputerSystem
            $os = Get-CimInstance Win32_OperatingSystem

            # A Hyper-V guest records the host it runs on here.
            $vhost = ''
            $gp = 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
            if (Test-Path $gp) {
                $g = Get-ItemProperty $gp -ErrorAction SilentlyContinue
                if ($g.PhysicalHostNameFullyQualified) { $vhost = $g.PhysicalHostNameFullyQualified }
                elseif ($g.PhysicalHostName) { $vhost = $g.PhysicalHostName }
                elseif ($g.HostName) { $vhost = $g.HostName }
            }

            $virt = 'physical'
            if ($cs.Model -match 'Virtual|VMware|KVM|Bochs' -or $cs.Manufacturer -match 'VMware|QEMU|Xen') {
                $virt = 'virtual'
            }

            $disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
                "{0} {1}/{2}GB" -f $_.DeviceID, [math]::Round(($_.Size - $_.FreeSpace)/1GB), [math]::Round($_.Size/1GB)
            })

            # SQL Server from the registry - no connection, no query.
            $sql = @()
            $inst = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'
            if (Test-Path $inst) {
                $p = Get-ItemProperty $inst -ErrorAction SilentlyContinue
                foreach ($nm in ($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
                    $setup = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($nm.Value)\Setup"
                    if (Test-Path $setup) {
                        $s = Get-ItemProperty $setup -ErrorAction SilentlyContinue
                        $sql += "{0}: {1} {2} ({3})" -f $nm.Name, $s.Edition, $s.PatchLevel, $s.Version
                    }
                }
            }

            # Hyper-V guests, when this machine is a host.
            $guests = @()
            if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
                $guests = @(Get-VM -ErrorAction SilentlyContinue | ForEach-Object {
                    "{0} [{1}] {2}GB" -f $_.Name, $_.State, [math]::Round($_.MemoryAssigned/1GB)
                })
            }

            [pscustomobject]@{
                HostName = $env:COMPUTERNAME
                OSName   = $os.Caption
                OSBuild  = "$($os.Version)"
                Maker    = $cs.Manufacturer
                Model    = $cs.Model
                Virt     = $virt
                VHost    = $vhost
                MemGB    = [math]::Round($cs.TotalPhysicalMemory/1GB)
                CPUs     = $cs.NumberOfLogicalProcessors
                Disks    = ($disks -join '  ')
                SQL      = ($sql -join ' | ')
                Guests   = ($guests -join ' | ')
            }
        }
        $rows += [pscustomobject]@{
            Code   = $t.Code
            Name   = $t.Name
            Host   = $t.Host
            Info   = $r
        }
        Write-Host ("  {0,-12} ok" -f $t.Code)
    } catch {
        $rows += [pscustomobject]@{ Code = $t.Code; Name = $t.Name; Host = $t.Host; Info = $null }
        Write-Host ("  {0,-12} FAILED: {1}" -f $t.Code, $_.Exception.Message) -ForegroundColor Red
    }
}

# ------------------------------------------------------------ main table
Write-Host ''
Write-Host '  == summary =='
$table = foreach ($x in $rows) {
    $i = $x.Info
    if (-not $i) {
        [pscustomobject]@{ 'Server'=$x.Code; 'OS'='(query failed)'; 'Type'=''; 'Memory'=''; 'SQL'='' }
        continue
    }
    $v = $i.Virt
    if ($i.Virt -eq 'virtual' -and $i.VHost) { $v = "virtual ({0})" -f $i.VHost }
    [pscustomobject]@{
        'Server'    = "{0} / {1}" -f $x.Code, $i.HostName
        'OS'        = ($i.OSName -replace 'Microsoft ', '')
        'Type' = $v
        'Memory'    = "{0}GB" -f $i.MemGB
        'SQL'       = $(if ($i.SQL) { $i.SQL } else { '-' })
    }
}
$table | Format-Table -AutoSize -Wrap

# ------------------------------------------------------------ detail
Write-Host '  == disks =='
foreach ($x in $rows) {
    if ($x.Info) { Write-Host ("  {0,-12} {1}" -f $x.Code, $x.Info.Disks) }
}

Write-Host ''
Write-Host '  == hyper-v guests =='
$any = $false
foreach ($x in $rows) {
    if ($x.Info -and $x.Info.Guests) {
        $any = $true
        Write-Host ("  {0,-12} {1}" -f $x.Code, $x.Info.Guests)
    }
}
if (-not $any) { Write-Host '  (none reported)' }

Write-Host ''
Write-Host '  == maker / model =='
foreach ($x in $rows) {
    if ($x.Info) { Write-Host ("  {0,-12} {1} / {2}" -f $x.Code, $x.Info.Maker, $x.Info.Model) }
}

if ($Csv) {
    $out = Join-Path $Dir ("server-inventory_{0}.csv" -f (Get-Date -f yyyyMMdd))
    $table | Export-Csv -Path $out -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-Host ("  csv -> {0}" -f $out) -ForegroundColor Green
}
Write-Host ''