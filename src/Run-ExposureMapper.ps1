# src/Run-ExposureMapper.ps1
Set-StrictMode -Version Latest

. "$PSScriptRoot\parsers.ps1"
. "$PSScriptRoot\correlate.ps1"

$OutputDir = Join-Path $PSScriptRoot "..\output"
if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

# Load inputs
$fw    = Read-FirewallCsv -Path (Join-Path $PSScriptRoot "..\data\firewall_sample.csv")
$f5    = Read-F5TmshVirtuals -Path (Join-Path $PSScriptRoot "..\data\f5_tmsh_virtuals.txt")
$conns = Read-F5SyslogConnections -Path (Join-Path $PSScriptRoot "..\data\f5_ltm_syslog_sample.log")

# Build indexes
$vipIndex  = Build-F5VipIndex -F5VipRows $f5
$connIndex = Build-F5ConnIndex -Connections $conns

# Full event-level report (may include duplicates due to multiple firewall hits)
$eventReport = Correlate-ExposureMap -FirewallEvents $fw -VipIndex $vipIndex -ConnIndex $connIndex

# Exposure summary (dedupe by external_dest + vip_name + pool_name + internal_targets)
$summary = $eventReport |
    Sort-Object external_dest, vip_name, pool_name, internal_targets |
    Group-Object external_dest, vip_name, pool_name, internal_targets |
    ForEach-Object {
        $first = $_.Group | Select-Object -First 1
        [PSCustomObject]@{
            external_dest    = $first.external_dest
            vip_name         = $first.vip_name
            pool_name        = $first.pool_name
            internal_targets = $first.internal_targets
            protocol         = $first.protocol
            first_seen_utc   = ($_.Group | Sort-Object first_seen_utc | Select-Object -First 1).first_seen_utc
            confidence       = ($_.Group | Sort-Object confidence -Descending | Select-Object -First 1).confidence
            evidence_ids     = ($_.Group | Select-Object -ExpandProperty evidence_ids | Sort-Object -Unique) -join ","
            fw_device        = ($_.Group | Select-Object -ExpandProperty fw_device | Sort-Object -Unique) -join ","
            fw_rule          = ($_.Group | Select-Object -ExpandProperty fw_rule | Sort-Object -Unique) -join ","
            hit_count        = $_.Count
        }
    }

# Export
$csvPath  = Join-Path $OutputDir "exposure_report.csv"
$jsonPath = Join-Path $OutputDir "exposure_report.json"

$summary | Export-Csv -NoTypeInformation -Path $csvPath
$summary | ConvertTo-Json -Depth 6 | Out-File -FilePath $jsonPath -Encoding utf8

Write-Host "Wrote:"
Write-Host "  $csvPath"
Write-Host "  $jsonPath"
Write-Host ""
Write-Host "Preview:"
$summary | Format-Table external_dest, vip_name, pool_name, internal_targets, confidence, hit_count
