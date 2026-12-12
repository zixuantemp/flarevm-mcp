"""Network tools (migrated from the 1.1.0 monolith)."""
import asyncio
import os

from .. import config as mcp_config, egress
from ..registry import ToolError, tool
from ..winrm_client import run_ps_async
from ..guest import resolve_tool_path
from ..guest import launch_gui_app
from ..fakenet import generate_fakenet_config
from ._common import _text
from ..psquote import ps_ident, ps_int, ps_path, ps_quote, win_arg


@tool(
    'monitor_network_realtime',
    description='Monitor network connections for a duration, returning new connections and DNS cache.',
    schema={'type': 'object',
     'properties': {'duration': {'type': 'integer',
                                 'description': 'Monitoring duration in seconds (default 30)',
                                 'default': 30}},
     'required': []},
    timeout=180,
    category='network',
)
async def _handle_monitor_network_realtime(args):
    duration = ps_int(args.get("duration", 30), 1, 600, "duration")
    ps = """
$duration = {duration}
$allConnections = @()
$startTime = Get-Date

Write-Output "=== Network Monitoring ({duration}s) ==="
Write-Output "Start time: $startTime"
Write-Output ""

# Get baseline connections
$baseline = Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
$baselineUdp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess

$newConnections = @()
$elapsed = 0

while ($elapsed -lt $duration) {{
    Start-Sleep -Seconds 1
    $elapsed++

    $current = Get-NetTCPConnection -ErrorAction SilentlyContinue
    foreach ($conn in $current) {{
        $key = "$($conn.LocalPort)-$($conn.RemoteAddress):$($conn.RemotePort)"
        $existing = $baseline | Where-Object {{
            $_.LocalPort -eq $conn.LocalPort -and $_.RemoteAddress -eq $conn.RemoteAddress -and $_.RemotePort -eq $conn.RemotePort
        }}
        if (-not $existing) {{
            $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
            $entry = "$($conn.State): $($conn.LocalAddress):$($conn.LocalPort) -> $($conn.RemoteAddress):$($conn.RemotePort) [PID:$($conn.OwningProcess) $($proc.ProcessName)]"
            if ($entry -notin $newConnections) {{
                $newConnections += $entry
            }}
        }}
    }}
}}

Write-Output "--- New TCP Connections ---"
if ($newConnections.Count -gt 0) {{
    $newConnections | ForEach-Object {{ Write-Output "  $_" }}
}} else {{
    Write-Output "  No new connections detected"
}}
Write-Output ""

Write-Output "--- DNS Cache ---"
$dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -First 50
if ($dnsCache) {{
    $dnsCache | ForEach-Object {{
        Write-Output "  $($_.Entry) -> $($_.Data) (TTL: $($_.TimeToLive))"
    }}
}} else {{
    Write-Output "  DNS cache empty or unavailable"
}}
Write-Output ""

Write-Output "--- Current Listening Ports ---"
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -First 20 | ForEach-Object {{
    $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
    Write-Output "  :$($_.LocalPort) [PID:$($_.OwningProcess) $($proc.ProcessName)]"
}}

Write-Output ""
Write-Output "Monitoring completed at $(Get-Date)"
""".format(duration=duration)
    stdout, stderr, code = await run_ps_async(ps, timeout=duration + 60)
    return _text(stdout)


@tool(
    'fakenet_start',
    description='Start FakeNet-NG with WinRM-safe config (excludes management ports).',
    schema={'type': 'object',
     'properties': {'extra_excluded_ports': {'type': 'string',
                                             'description': 'Comma-separated additional ports to '
                                                            'exclude',
                                             'default': ''}},
     'required': []},
    timeout=120,
    category='network',
)
async def _handle_fakenet_start(args):
    # FakeNet passes some traffic through on purpose (svchost/System, management ports). On top of the
    # egress gateway that traffic would reach the real internet, so the two never run together.
    if os.path.isfile(mcp_config.EGRESS_CTL):
        try:
            st = await egress.status()
        except ToolError:
            st = {}
        if st.get("state") == "up":
            raise ToolError("The egress gateway is up: FakeNet would run on top of a real route. Run egress_stop "
                            "first, or use egress_start(profile='simulated') for simulation behind the gateway.")
    extra = args.get("extra_excluded_ports", "")
    excluded = [5985, 5986, 445, 139, 13337]
    if extra:
        for p in extra.split(","):
            p = p.strip()
            if p.isdigit():
                excluded.append(int(p))

    # Determine the analyst (Kali) host IP from the live WinRM connection so the
    # FakeNet HostBlackList actually shields it. The previous code passed the
    # port list positionally as kali_ip, producing an invalid HostBlackList.
    kali_ip = None
    try:
        ip_out, _, _ = await run_ps_async(
            "(Get-NetTCPConnection -LocalPort 5985 -State Established "
            "-ErrorAction SilentlyContinue | Select-Object -First 1).RemoteAddress",
            timeout=15)
        ip_out = ip_out.strip().split("\n")[0].strip()
        if ip_out.count(".") == 3:
            kali_ip = ip_out
    except Exception:
        kali_ip = None

    # ── Network pre-flight: dead gateway + static ARP + DNS ───────────────────
    # FakeNet-NG's WinDivert hook only sees packets the stack actually emits.
    # On the air-gapped VM a dead default route is not enough: the next hop
    # never answers ARP, so Windows drops the SYN and answers itself with ICMP
    # host-unreachable before the diverter sees it (verified 2026-10-30 with
    # FakeNet's own pcap). So we also pin a permanent neighbour entry with a
    # fake locally-administered MAC; with FakeNet down those frames die on the
    # host-only switch. DNS is pointed at the VM itself so FakeNet's DNS
    # listener answers. Everything goes in ActiveStore only (gone on reboot),
    # and what we added is recorded in a marker file that fakenet_stop reverts.
    ps_gw = r"""
$marker = 'C:\temp\mcp_netstate_fakenet.txt'
$fakeMac = '02-00-5E-FA-CE-01'
New-Item -ItemType Directory -Path 'C:\temp' -Force | Out-Null
$added = @()
$vmAddr = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
          Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' -and $_.PrefixOrigin -ne 'WellKnown' } |
          Sort-Object InterfaceIndex | Select-Object -First 1
if (-not $vmAddr) {
    Write-Output "GW_WARN: could not determine VM IP — FakeNet may only intercept local traffic"
    return
}
$vmIp = $vmAddr.IPAddress; $ifIdx = $vmAddr.InterfaceIndex
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
         Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric | Select-Object -First 1
if ($route) {
    $gw = $route.NextHop; $ifIdx = $route.InterfaceIndex
    $msg = "GW_OK: default route already present via $gw"
} else {
    $octets = $vmIp -split '\.'
    $gw = "$($octets[0]).$($octets[1]).$($octets[2]).1"
    New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $ifIdx -NextHop $gw `
        -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null
    $added += "route|$ifIdx|$gw"
    $msg = "GW_ADDED: fake gateway $gw derived from VM IP $vmIp"
}
$n = Get-NetNeighbor -InterfaceIndex $ifIdx -IPAddress $gw -ErrorAction SilentlyContinue
if (-not $n -or $n.State -in @('Unreachable', 'Incomplete')) {
    Remove-NetNeighbor -InterfaceIndex $ifIdx -IPAddress $gw -Confirm:$false -ErrorAction SilentlyContinue
    New-NetNeighbor -InterfaceIndex $ifIdx -IPAddress $gw -LinkLayerAddress $fakeMac `
        -State Permanent -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null
    $added += "neighbor|$ifIdx|$gw"
    $msg += ", static ARP $gw -> $fakeMac"
}
$dns = (Get-DnsClientServerAddress -InterfaceIndex $ifIdx -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
if (-not $dns) {
    Set-DnsClientServerAddress -InterfaceIndex $ifIdx -ServerAddresses $vmIp -ErrorAction SilentlyContinue
    $added += "dns|$ifIdx|"
    $msg += ", DNS -> $vmIp"
}
$added | Add-Content -Path $marker -Encoding ASCII
$ok = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $gw }
if ($ok) { Write-Output $msg }
else { Write-Output "GW_WARN: could not add default route via $gw — FakeNet may only intercept local traffic" }
"""
    gw_out, gw_err, _ = await run_ps_async(ps_gw, timeout=30)
    gw_status = gw_out.strip().split("\n")[0].strip()

    config = generate_fakenet_config(kali_ip=kali_ip, excluded_ports=excluded)

    # Write config to FlareVM
    config_escaped = config.replace("'", "''")
    ps_write = """
New-Item -ItemType Directory -Path "C:\\temp" -Force | Out-Null
@'
{config}
'@ | Out-File -FilePath "C:\\temp\\fakenet_mcp.ini" -Encoding ASCII
Write-Output "Config written to C:\\temp\\fakenet_mcp.ini"
""".format(config=config_escaped)
    stdout, stderr, code = await run_ps_async(ps_write, timeout=30)
    if code != 0:
        return _text("Failed to write FakeNet config: {} {}".format(stderr, stdout))

    # Clear stale capture artifacts so fakenet_stop reports only this run.
    await run_ps_async(
        'New-Item -ItemType Directory -Path "C:\\temp\\fakenet_logs" -Force | Out-Null; '
        'Remove-Item "C:\\temp\\fakenet_logs\\*" -Recurse -Force -ErrorAction SilentlyContinue',
        timeout=20)

    # Launch FakeNet directly via scheduled task — it needs the interactive
    # session for DNS/driver interception. (A .bat wrapper to redirect the
    # console is unreliable through Task Scheduler, so we collect FakeNet's
    # own pcap/dump artifacts in fakenet_stop instead.)
    fakenet_path = await resolve_tool_path("fakenet", "fakenet")
    result = await launch_gui_app(
        fakenet_path,
        arguments='-c "C:\\temp\\fakenet_mcp.ini"',
        task_name="MCP_FakeNet",
    )
    await asyncio.sleep(3)

    return _text("=== FakeNet-NG Started ===\n"
                 "Gateway pre-flight: {}\n"
                 "Config: C:\\temp\\fakenet_mcp.ini\n"
                 "Excluded ports: {}\n"
                 "Task: {}\n\n"
                 "FakeNet is now intercepting network traffic.\n"
                 "Use fakenet_stop to retrieve logs.".format(
                     gw_status,
                     ",".join(str(p) for p in excluded), result
                 ))


@tool(
    'fakenet_stop',
    description='Stop FakeNet-NG and retrieve captured logs.',
    schema={'type': 'object', 'properties': {}, 'required': []},
    timeout=60,
    category='network',
)
async def _handle_fakenet_stop(args):
    ps = r"""
# Stop the scheduled task and the FakeNet process tree. FakeNet-NG runs as a
# PyInstaller bundle named fakenet.exe; the .bat launcher may have spawned it.
Unregister-ScheduledTask -TaskName "MCP_FakeNet" -Confirm:$false -ErrorAction SilentlyContinue
Stop-Process -Name "fakenet*" -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Write-Output "=== FakeNet-NG Stopped ==="
Write-Output ""

# FakeNet-NG writes a packet capture (packets_*.pcap) and HTTP POST dumps to
# its working directory. Launched via Task Scheduler that CWD is System32, which
# WOW64 redirects to SysWOW64 for the 32-bit FakeNet 3.5 build, so sweep the
# likely locations for artifacts from the last 15 minutes.
$cutoff = (Get-Date).AddMinutes(-15)
$searchDirs = @("C:\temp\fakenet_logs", "C:\temp", "C:\Windows\SysWOW64", "C:\Windows\System32",
                "C:\Tools\fakenet\fakenet3.5",
                "$env:LOCALAPPDATA\FakeNet-NG",
                "$env:USERPROFILE\Desktop")
$artifacts = foreach ($d in $searchDirs) {
    Get-ChildItem -Path $d -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -gt $cutoff -and
            ($_.Name -match 'packets_.*\.pcap$' -or $_.Name -match '^(http|nbns|dns|fakenet).*\.(txt|log|html)$') }
}
if ($artifacts) {
    Write-Output "--- Captured FakeNet Artifacts ---"
    $artifacts | Sort-Object LastWriteTime -Descending | ForEach-Object {
        Write-Output "  $($_.FullName) - $($_.Length) bytes - $($_.LastWriteTime)"
    }
    # Move the pcap(s) into the log dir for easy retrieval/download.
    New-Item -ItemType Directory -Path "C:\temp\fakenet_logs" -Force | Out-Null
    $artifacts | Where-Object { $_.Name -match 'packets_.*\.pcap$' } | ForEach-Object {
        Move-Item $_.FullName -Destination "C:\temp\fakenet_logs\" -Force -ErrorAction SilentlyContinue
    }
    Write-Output ""
    Write-Output "PCAP(s) moved to C:\temp\fakenet_logs\ (use download_file to retrieve)."
} else {
    Write-Output "No FakeNet capture artifacts found in the last 15 min."
    Write-Output "Tip: FakeNet writes packets_*.pcap to its working directory (often"
    Write-Output "C:\Tools\fakenet\fakenet3.5\ or C:\Windows\System32 when run via Task Scheduler)."
    Write-Output "If TCP was never diverted, check that fakenet_start reported a static ARP entry"
    Write-Output "for the gateway: without one Windows drops the SYN before the diverter sees it."
}
"""
    stdout, stderr, code = await run_ps_async(ps, timeout=60)
    result = stdout
    if stderr:
        result += "\n--- Warnings ---\n" + stderr

    # Revert only the route / ARP entry / DNS that fakenet_start recorded as
    # added. Separate call: pywinrm sends -EncodedCommand (UTF-16 base64), and
    # one combined script overflows cmd's 8191-char command line.
    ps_revert = r"""
$marker = 'C:\temp\mcp_netstate_fakenet.txt'
if (Test-Path $marker) {
    foreach ($line in Get-Content $marker) {
        $kind, $ifIdx, $gw = $line -split '\|'
        switch ($kind) {
            'route'    { Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $ifIdx -NextHop $gw `
                             -Confirm:$false -ErrorAction SilentlyContinue }
            'neighbor' { Remove-NetNeighbor -InterfaceIndex $ifIdx -IPAddress $gw -Confirm:$false `
                             -ErrorAction SilentlyContinue }
            'dns'      { Set-DnsClientServerAddress -InterfaceIndex $ifIdx -ResetServerAddresses `
                             -ErrorAction SilentlyContinue }
        }
        Write-Output "Network reverted: $line"
    }
    Remove-Item $marker -Force -ErrorAction SilentlyContinue
}
"""
    rv_out, _, _ = await run_ps_async(ps_revert, timeout=30)
    if rv_out.strip():
        result += "\n" + rv_out
    return _text(result)


@tool(
    'wireshark_capture',
    description='Start/stop packet capture with tshark.',
    schema={'type': 'object',
     'properties': {'action': {'type': 'string',
                               'description': 'start or stop',
                               'enum': ['start', 'stop']},
                    'duration': {'type': 'integer',
                                 'description': 'Capture duration in seconds (for start)',
                                 'default': 60},
                    'output_path': {'type': 'string',
                                    'description': 'PCAP output path',
                                    'default': 'C:\\temp\\capture.pcap'},
                    'interface': {'type': 'string',
                                  'description': 'Capture interface (default 1)',
                                  'default': '1'}},
     'required': ['action']},
    timeout=120,
    category='network',
)
async def _handle_wireshark_capture(args):
    action = args["action"]
    output_path = args.get("output_path", "C:\\temp\\capture.pcap")
    out_q = ps_path(output_path, "output_path")
    interface = ps_ident(args.get("interface", "1"), "interface")

    if action == "start":
        duration = ps_int(args.get("duration", 60), 1, 3600, "duration")
        # Find tshark
        ps_find = """
$paths = @("C:\\ProgramData\\chocolatey\\bin\\tshark.exe", "C:\\Program Files\\Wireshark\\tshark.exe")
foreach ($p in $paths) { if (Test-Path $p) { Write-Output $p; exit 0 } }
$w = where.exe tshark 2>$null | Select-Object -First 1
if ($w) { Write-Output $w } else { Write-Output "NOT_FOUND" }
"""
        tshark_stdout, _, _ = await run_ps_async(ps_find, timeout=15)
        tshark_path = tshark_stdout.strip().split("\n")[0].strip()
        if tshark_path == "NOT_FOUND":
            return _text("tshark not found on FlareVM")

        argl = "-i {} -w {} -a duration:{}".format(interface, win_arg(output_path, "output_path"), duration)
        ps = 'Start-Process -FilePath {} -ArgumentList {} -NoNewWindow -PassThru | Select-Object Id | Format-List'.format(
            ps_quote(tshark_path), ps_quote(argl))
        stdout, stderr, code = await run_ps_async(ps, timeout=30)
        return _text("=== Packet Capture Started ===\n"
                     "Interface: {}\nDuration: {}s\nOutput: {}\n{}".format(
                         interface, duration, output_path, stdout
                     ))
    else:  # stop
        ps = """
$p = {path}
Stop-Process -Name "tshark" -Force -ErrorAction SilentlyContinue
Stop-Process -Name "dumpcap" -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
if (Test-Path -LiteralPath $p) {{
    $size = (Get-Item -LiteralPath $p).Length
    Write-Output "=== Packet Capture Stopped ==="
    Write-Output "File: $p"
    Write-Output "Size: $size bytes"
}} else {{
    Write-Output "Capture stopped but PCAP file not found at $p"
}}
""".format(path=out_q)
        stdout, stderr, code = await run_ps_async(ps, timeout=30)
        return _text(stdout)