<#
    Load-DotEnv.ps1  (tiny .env loader)
    Reads a .env file and returns a hashtable of key -> value.
    - ignores blank lines and lines starting with #
    - splits on the FIRST '=' only (values may contain '=')
    - trims surrounding whitespace and optional surrounding quotes
    Usage:
      . .\Load-DotEnv.ps1
      $env = Import-DotEnv "$PSScriptRoot\.env"
      $token = $env['TELEGRAM_BOT_TOKEN']
#>
function Import-DotEnv {
    param([string]$Path = "$PSScriptRoot\.env")
    $map = @{}
    if (-not (Test-Path $Path)) {
        Write-Host "[.env] not found: $Path" -ForegroundColor DarkYellow
        return $map
    }
    # -Encoding UTF8 is required. .env has no BOM, so without it Windows
    # PowerShell 5.1 reads it as CP949 and any Korean value comes back
    # mangled. MAIL_FROM_NAME was wrong this way until 2026-11-26.
    foreach ($line in Get-Content -Path $Path -Encoding UTF8) {
        $t = $line.Trim()
        if ($t -eq '' -or $t.StartsWith('#')) { continue }
        $idx = $t.IndexOf('=')
        if ($idx -lt 1) { continue }
        $k = $t.Substring(0, $idx).Trim()
        $v = $t.Substring($idx + 1).Trim()
        if ($v.Length -ge 2 -and (($v[0] -eq '"' -and $v[-1] -eq '"') -or ($v[0] -eq "'" -and $v[-1] -eq "'"))) {
            $v = $v.Substring(1, $v.Length - 2)
        }
        $map[$k] = $v
    }
    return $map
}