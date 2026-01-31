# F5 BIG-IP Exposure Mapper (External VIP -> Internal Pool Members)

## What this project does
This project maps **internet-facing external destinations (VIPs)** to the **internal systems that actually receive the traffic** behind an F5 BIG-IP LTM.

It ingests:
- Firewall allow/deny logs (what hit the public IP:port)
- F5 BIG-IP tmsh-style virtual server config output (VIP -> pool -> members)
- F5 syslog-style connection evidence (VIP traffic forwarded to a pool member)

It outputs a deduplicated report showing:
- External destination (public VIP:port)
- VIP name and pool name
- Internal pool members (internal IP:port)
- Confidence level (high when corroborated by connection evidence)
- Evidence IDs (firewall log IDs + F5 connection IDs)
- Hit count per VIP

## Why this matters (security context)
Security teams often see:
- **External exposure** (public IPs and open ports)
- **Internal assets** (hosts, services, vulnerabilities)

Load balancers and NAT break attribution unless you can correlate:
**external VIP -> internal target**
This project demonstrates that correlation workflow in a repeatable way.

## Data inputs (sample files)
Located in `/data`:
- `firewall_sample.csv`  
  Simulated perimeter firewall logs showing inbound traffic to public VIPs.
- `f5_tmsh_virtuals.txt`  
  Simulated BIG-IP tmsh output describing virtual servers, pools, and pool members.
- `f5_ltm_syslog_sample.log`  
  Simulated syslog events showing VIP traffic being forwarded to pool members.

## How it works (high level)
### Architecture overview

![F5 BIG-IP Exposure Mapping Architecture](docs/architecture.png)

1. Parse firewall CSV into normalized objects with a join key: `dest_ip|dest_port`
2. Parse F5 tmsh virtual server definitions into a VIP mapping key: `vip_ip|vip_port`
3. Parse F5 syslog events into connection evidence keyed by `vip_ip|vip_port`
4. Correlate firewall ALLOW events to VIP mappings
5. Raise confidence to **high** when syslog evidence exists for the VIP
6. Deduplicate into one row per external destination and export CSV + JSON

## Run it
From the repo root:

```powershell
powershell -ExecutionPolicy Bypass -File .\src\Run-ExposureMapper.ps1
