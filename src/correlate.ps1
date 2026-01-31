# src/correlate.ps1
Set-StrictMode -Version Latest

function Build-F5VipIndex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object[]]$F5VipRows
    )

    # Index: vip_key -> object with vip_name, pool_name, members[]
    $index = @{}

    foreach ($row in $F5VipRows) {
        $key = $row.vip_key

        if (-not $index.ContainsKey($key)) {
            $index[$key] = [PSCustomObject]@{
                vip_key   = $key
                vip_name  = $row.vip_name
                pool_name = $row.pool_name
                members   = New-Object System.Collections.Generic.List[object]
            }
        }

        $index[$key].members.Add([PSCustomObject]@{
            member_ip   = $row.member_ip
            member_port = $row.member_port
        }) | Out-Null
    }

    return $index
}

function Build-F5ConnIndex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object[]]$Connections
    )

    # Index: vip_key -> list of connections
    $idx = @{}
    foreach ($c in $Connections) {
        $k = $c.vip_key
        if (-not $idx.ContainsKey($k)) { $idx[$k] = @() }
        $idx[$k] += $c
    }
    return $idx
}

function Correlate-ExposureMap {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object[]]$FirewallEvents,

        [Parameter(Mandatory)]
        [hashtable]$VipIndex,

        [Parameter()]
        [hashtable]$ConnIndex
    )

    foreach ($e in $FirewallEvents | Where-Object { $_.action -eq "ALLOW" }) {

        $key = $e.dest_key

        if ($VipIndex.ContainsKey($key)) {
            $vip = $VipIndex[$key]

            $confidence = "medium"
            $evidence = @($e.log_id)

            if ($ConnIndex -and $ConnIndex.ContainsKey($key)) {
                $confidence = "high"
                # Include up to 2 connection IDs as supporting evidence
                $evidence += ($ConnIndex[$key] | Select-Object -First 2 | ForEach-Object { $_.conn_id })
            }

            $internalTargets = ($vip.members | ForEach-Object { "$($_.member_ip):$($_.member_port)" }) -join "; "

            [PSCustomObject]@{
                external_dest    = "$($e.dest_ip):$($e.dest_port)"
                vip_name         = $vip.vip_name
                pool_name        = $vip.pool_name
                internal_targets = $internalTargets
                protocol         = $e.protocol
                first_seen_utc   = $e.timestamp_utc.ToString("o")
                confidence       = $confidence
                evidence_ids     = ($evidence -join ",")
                fw_rule          = $e.rule
                fw_device        = $e.fw_device
            }
        }
        else {
            # ALLOW event but no VIP mapping found (could be direct-to-host or missing config export)
            [PSCustomObject]@{
                external_dest    = "$($e.dest_ip):$($e.dest_port)"
                vip_name         = ""
                pool_name        = ""
                internal_targets = ""
                protocol         = $e.protocol
                first_seen_utc   = $e.timestamp_utc.ToString("o")
                confidence       = "low"
                evidence_ids     = $e.log_id
                fw_rule          = $e.rule
                fw_device        = $e.fw_device
            }
        }
    }
}
