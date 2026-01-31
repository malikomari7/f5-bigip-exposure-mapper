# src/parsers.ps1
Set-StrictMode -Version Latest

function Read-FirewallCsv {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Firewall CSV not found: $Path"
    }

    $rows = Import-Csv -LiteralPath $Path

    foreach ($r in $rows) {

        # Parse timestamp as UTC DateTime
        $ts = [DateTime]::Parse(
            $r.timestamp,
            $null,
            [System.Globalization.DateTimeStyles]::AssumeUniversal
        ).ToUniversalTime()

        # Normalize into a canonical schema
        [PSCustomObject]@{
            timestamp_utc = $ts
            src_ip        = ($r.src_ip).Trim()
            dest_ip       = ($r.dest_ip).Trim()
            dest_port     = [int]$r.dest_port
            protocol      = ($r.protocol).Trim().ToUpper()
            action        = ($r.action).Trim().ToUpper()
            rule          = ($r.rule).Trim()
            fw_device     = ($r.device).Trim()
            log_id        = ($r.log_id).Trim()

            # Convenience join key for later correlation
            dest_key      = ("{0}|{1}" -f ($r.dest_ip).Trim(), ([int]$r.dest_port))
        }
    }
}

function Convert-F5ServiceToPort {
    param([Parameter(Mandatory)][string]$Service)

    $s = $Service.Trim().ToLower()

    switch ($s) {
        "http"  { return 80 }
        "https" { return 443 }
        default {
            # If it's already numeric, return it; otherwise throw
            if ($s -match '^\d+$') { return [int]$s }
            throw "Unknown F5 service/port value: '$Service'"
        }
    }
}

function Read-F5TmshVirtuals {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "F5 tmsh virtuals file not found: $Path"
    }

    $lines = Get-Content -LiteralPath $Path

    $currentVipName = $null
    $currentVipIp   = $null
    $currentVipPort = $null
    $currentPool    = $null

    foreach ($line in $lines) {
        $l = $line.Trim()

        if ($l -match '^ltm\s+virtual\s+(?<vip>\S+)\s*\{$') {
            $currentVipName = $Matches.vip
            $currentVipIp   = $null
            $currentVipPort = $null
            $currentPool    = $null
            continue
        }

        if ($l -match '^destination\s+(?<ip>[^:]+):(?<svc>\S+)$') {
            $currentVipIp   = $Matches.ip.Trim()
            $currentVipPort = Convert-F5ServiceToPort -Service $Matches.svc
            continue
        }

        if ($l -match '^pool\s+(?<pool>\S+)\s*\{$') {
            $currentPool = $Matches.pool.Trim()
            continue
        }

        # Member line example: 10.10.10.21:8443
        if ($l -match '^(?<mip>\d{1,3}(\.\d{1,3}){3}):(?<mport>\d+)$') {
            if (-not $currentVipName -or -not $currentVipIp -or -not $currentVipPort -or -not $currentPool) {
                throw "Parser state incomplete when reading member line: '$l'"
            }

            [PSCustomObject]@{
                vip_name    = $currentVipName
                vip_ip      = $currentVipIp
                vip_port    = [int]$currentVipPort
                pool_name   = $currentPool
                member_ip   = $Matches.mip
                member_port = [int]$Matches.mport

                # Join key to match firewall dest_key
                vip_key     = ("{0}|{1}" -f $currentVipIp, [int]$currentVipPort)
            }
        }
    }
}

function Read-F5SyslogConnections {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "F5 syslog file not found: $Path"
    }

    $lines = Get-Content -LiteralPath $Path

    foreach ($line in $lines) {

        # Example:
        # 2026-01-28T14:01:12Z host=f5-ltm-01 ... msg="vip=vip_web_https client=198.51.100.23:53122 vip_ip=203.0.113.10:443 member=10.10.10.21:8443 status=OK conn_id=LB90001"

        if ($line -match '^(?<ts>\S+)\s+.*\smsg="(?<msg>.*)"\s*$') {

            $ts = [DateTime]::Parse(
                $Matches.ts,
                $null,
                [System.Globalization.DateTimeStyles]::AssumeUniversal
            ).ToUniversalTime()

            $msg = $Matches.msg

            if ($msg -match 'vip=(?<vip>\S+)\s+client=(?<client>\S+)\s+vip_ip=(?<vipip>\S+)\s+member=(?<member>\S+)\s+status=(?<status>\S+)\s+conn_id=(?<id>\S+)') {

                $vipIpPort = $Matches.vipip.Split(':')
                $memIpPort = $Matches.member.Split(':')

                [PSCustomObject]@{
                    timestamp_utc = $ts
                    vip_name      = $Matches.vip
                    client        = $Matches.client
                    vip_ip        = $vipIpPort[0]
                    vip_port      = [int]$vipIpPort[1]
                    member_ip     = $memIpPort[0]
                    member_port   = [int]$memIpPort[1]
                    status        = $Matches.status
                    conn_id       = $Matches.id

                    # Join key to match firewall dest_key and tmsh vip_key
                    vip_key       = ("{0}|{1}" -f $vipIpPort[0], [int]$vipIpPort[1])

                    raw           = $line
                }
            }
        }
    }
}
