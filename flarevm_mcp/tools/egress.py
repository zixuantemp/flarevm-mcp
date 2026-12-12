"""Controlled internet egress for the VM, through the analyst host.

The VM gets a default route and DNS pointing at the analyst host, where every packet is
filtered (nftables), logged, captured (pcap ring) and HTTP(S) is transparently intercepted
(mitmweb, with TLS decryption via an installed CA). See scripts/egress/ and
docs/CONFIGURATION.md ("Controlled egress").
"""
import asyncio
import base64
import datetime as _dt
import hashlib
import os
import ssl

from .. import egress, fwpolicy
from ..psquote import ps_quote
from ..registry import ToolError, tool
from ..transfer import run_ps_script

MARKER = "C:\\temp\\mcp_netstate_egress.txt"
FAKENET_MARKER = "C:\\temp\\mcp_netstate_fakenet.txt"

def _stderr_lines(err):
    """Real error text only: PowerShell's progress stream arrives on stderr as a '#< CLIXML' blob."""
    err = (err or "").strip()
    return [] if not err or err.startswith("#< CLIXML") else [err]


def _public(st):
    return {k: v for k, v in st.items() if not k.startswith("_")}


def _ca(st):
    pem_path = st.get("mitm_ca")
    if not pem_path or not os.path.isfile(pem_path):
        return None, None
    with open(pem_path, encoding="ascii") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    return base64.b64encode(der).decode("ascii"), hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()  # Windows thumbprint


def vm_setup_script(vm_ip, gw, ca_b64=None, thumb=None):
    """PowerShell that points the VM at the gateway (route, DNS, CA), records only what it
    changed in MARKER (ActiveStore only, nothing persistent), and warns about bypass paths."""
    ca_block = ""
    if ca_b64:
        ca_block = r"""
$thumb = {thumb}
if (-not (Test-Path "Cert:\LocalMachine\Root\$thumb")) {{
    $f = Join-Path $env:TEMP ('mcp_egress_ca_' + [guid]::NewGuid().ToString('N') + '.cer')
    [IO.File]::WriteAllBytes($f, [Convert]::FromBase64String({b64}))
    Import-Certificate -FilePath $f -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Remove-Item $f -Force -ErrorAction SilentlyContinue
    $lines += "ca|$thumb|"
    Write-Output "CA: mitmproxy CA installed in LocalMachine\Root ($thumb)"
}} else {{ Write-Output "CA: already trusted ($thumb)" }}
""".format(thumb=ps_quote(thumb), b64=ps_quote(ca_b64))
    return r"""
$ErrorActionPreference = 'Stop'
$marker = {marker}; $gw = {gw}; $vmip = {vmip}
if ((Test-Path {fnmarker}) -or (Get-Process -Name 'fakenet*' -ErrorAction SilentlyContinue)) {{
    Write-Output 'EGRESS_ERR: FakeNet is active on the VM - run fakenet_stop first'; exit 3
}}
New-Item -ItemType Directory -Path 'C:\temp' -Force | Out-Null
$lines = @(); if (Test-Path $marker) {{ $lines = @(Get-Content $marker) }}
$addr = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $vmip -ErrorAction SilentlyContinue
if (-not $addr) {{ Write-Output "EGRESS_ERR: no interface holds $vmip"; exit 3 }}
$if = $addr.InterfaceIndex
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $if -ErrorAction SilentlyContinue | Where-Object NextHop -eq $gw
if (-not $r) {{
    New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $if -NextHop $gw -RouteMetric 5 -PolicyStore ActiveStore | Out-Null
    $lines += "route|$if|$gw"; Write-Output "Route: default via $gw added (ActiveStore)"
}} else {{ Write-Output "Route: default via $gw already present" }}
$cur = @((Get-DnsClientServerAddress -InterfaceIndex $if -AddressFamily IPv4).ServerAddresses)
if (($cur -join ',') -ne $gw) {{
    if (-not ($lines | Where-Object {{ $_ -like "dns|$if|*" }})) {{ $lines += "dns|$if|" + ($cur -join ',') }}
    Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses $gw
    Write-Output ("DNS: " + ($cur -join ',') + " -> $gw")
}} else {{ Write-Output "DNS: already $gw" }}
Clear-DnsClientCache
{ca_block}
$lines | Set-Content -Path $marker -Encoding ASCII
Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object {{ $_.InterfaceIndex -ne $if }} |
    ForEach-Object {{ Write-Output "EGRESS_WARN: default route via $($_.NextHop) on ifIndex $($_.InterfaceIndex) bypasses the gateway" }}
Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {{ $_.Status -eq 'Up' -and $_.ifIndex -ne $if }} |
    ForEach-Object {{ Write-Output "EGRESS_WARN: adapter '$($_.Name)' is up and not behind the gateway" }}
""".format(marker=ps_quote(MARKER), gw=ps_quote(gw), vmip=ps_quote(vm_ip), fnmarker=ps_quote(FAKENET_MARKER),
           ca_block=ca_block)


VM_REVERT_SCRIPT = r"""
$marker = {marker}
if (-not (Test-Path $marker)) {{ Write-Output 'VM: nothing recorded to revert'; exit 0 }}
foreach ($line in Get-Content $marker) {{
    $kind, $a, $b = $line -split '\|', 3
    switch ($kind) {{
        'route' {{ Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $a -NextHop $b -Confirm:$false -ErrorAction SilentlyContinue }}
        'dns'   {{ if ($b) {{ Set-DnsClientServerAddress -InterfaceIndex $a -ServerAddresses ($b -split ',') }}
                   else {{ Set-DnsClientServerAddress -InterfaceIndex $a -ResetServerAddresses }} }}
        'ca'    {{ if ($a -match '^[0-9A-F]{{40}}$') {{ Remove-Item "Cert:\LocalMachine\Root\$a" -Force -ErrorAction SilentlyContinue }} }}
    }}
    Write-Output "VM reverted: $line"
}}
Clear-DnsClientCache
Remove-Item $marker -Force -ErrorAction SilentlyContinue
""".format(marker=ps_quote(MARKER))


@tool(
    'egress_start',
    description='Bring up the controlled, firewalled network for the VM through the analyst host. Always: '
                'private/LAN ranges, IPv6, QUIC, DoT and unsolicited inbound dropped; every packet through '
                'Suricata inline (fail closed: if it stops, the VM is offline); DNS via dnsmasq; full pcap. '
                'The firewall policy (fw_* tools) decides each new connection: drop, reject, simulate (fake '
                'services: mitmweb for HTTP(S), INetSim for the rest) or allow (real internet). profile sets the '
                'policy default: isolated=drop, simulated=simulate, internet=allow, keep=leave as stored (a new '
                'policy starts as isolated). With profile internet a detonated sample WILL reach the internet. '
                'VM side: route + DNS to the host and the mitmproxy CA (ActiveStore only, reverted by '
                'egress_stop). Refuses while FakeNet is active.',
    schema={'type': 'object',
            'properties': {'profile': {'type': 'string', 'enum': ['keep', 'isolated', 'simulated', 'internet'],
                                       'default': 'keep'},
                           'intercept': {'type': 'boolean', 'default': True,
                                         'description': 'Also route ALLOWED TCP 80/443 through mitmproxy (TLS '
                                                        'decryption, interactive). Simulated HTTP(S) always is.'},
                           'configure_vm': {'type': 'boolean', 'default': True,
                                            'description': 'Also set route/DNS/CA on the VM'}},
            'required': []},
    timeout=300,
    category='egress',
)
async def _handle_egress_start(args):
    profile = args.get("profile", "keep")
    intercept = "on" if args.get("intercept", True) else "off"
    pre = await egress.status()
    pol = egress.read_policy(pre)
    if profile != "keep":
        pol["default"] = fwpolicy.PROFILES[profile]
    egress.write_policy(pre, fwpolicy.public_policy(pol))
    st = await egress.ctl("up", intercept)
    result = {"host": egress.parse_kv(st["_raw"]),
              "policy": {"default": pol["default"], "rules": len(pol["rules"])}}
    if args.get("configure_vm", True):
        ca_b64, thumb = None, None
        for _ in range(10):          # mitmproxy writes its CA on first start
            ca_b64, thumb = _ca(st)
            if ca_b64:
                break
            await asyncio.sleep(0.5)
        script = vm_setup_script(st["vm"], st["gateway"], ca_b64, thumb)
        out, err, code = await run_ps_script(script, timeout=90, script_name="mcp_egress_setup")
        vm_lines = [ln for ln in out.splitlines() if ln.strip()]
        result["vm"] = vm_lines + _stderr_lines(err)
        if code != 0 or any(ln.startswith("EGRESS_ERR") for ln in vm_lines):
            await egress.ctl("down")
            raise ToolError("VM setup failed, egress brought down again:\n" + "\n".join(result["vm"]))
        result["warnings"] = [ln for ln in vm_lines if ln.startswith("EGRESS_WARN")]
    result["next"] = ("fw_rule / fw_policy to change what passes; fw_test to check a destination; fw_hits for "
                      "rule counters; mitmweb UI {} (password in {}); egress_rule mode cut = kill switch; "
                      "egress_stop when done".format(st.get("mitm_ui"), st.get("mitm_password_file")))
    return result


@tool(
    'egress_stop',
    description='Turn controlled egress off: remove the NAT/filter rules and stop the proxy, DNS and capture on '
                'the analyst host (the VM is offline again), then revert the route/DNS/CA that egress_start set '
                'on the VM. Logs, flows and pcaps are kept for egress_export_pcap.',
    schema={'type': 'object', 'properties': {'revert_vm': {'type': 'boolean', 'default': True}}, 'required': []},
    timeout=120,
    category='egress',
)
async def _handle_egress_stop(args):
    st = await egress.ctl("down")   # host first: cut the path even if the VM is unreachable
    result = {"host": egress.parse_kv(st["_raw"])}
    if args.get("revert_vm", True):
        try:
            out, err, code = await run_ps_script(VM_REVERT_SCRIPT, timeout=60, script_name="mcp_egress_revert")
            result["vm"] = [ln for ln in out.splitlines() if ln.strip()] + _stderr_lines(err)
        except Exception as exc:  # VM down: host side is already closed
            result["vm"] = ["VM revert failed ({}); revert by hand or revert the snapshot".format(exc)]
    return result


@tool(
    'egress_status',
    description='State of the egress gateway (mode, intercept, services incl. Suricata and INetSim, the applied '
                'firewall policy, mitmweb UI) plus counters of logged connections, drops, DNS queries and HTTP flows.',
    schema={'type': 'object', 'properties': {}, 'required': []},
    timeout=60,
    category='egress',
)
async def _handle_egress_status(args):
    st = await egress.status()
    res = _public(st)
    applied = egress.applied_policy(st)
    if applied:
        res["policy"] = {"default": applied["policy"]["default"], "rules": len(applied["policy"]["rules"])}
    if st.get("data") and os.path.isdir(st["data"]):
        res["counters"] = egress.log_counts(st["data"])
    return res


@tool(
    'egress_rule',
    description='Live switches: mode open|cut (cut = kill switch, overrides the firewall policy and also kills '
                'open connections), intercept on|off (allowed 80/443 through mitmproxy), hostaccess open|closed '
                '(VM -> analyst-host services other than DNS). Destinations are managed with fw_rule.',
    schema={'type': 'object',
            'properties': {'action': {'type': 'string', 'enum': list(egress.RULE_ACTIONS)},
                           'value': {'type': 'string', 'description': 'The new setting'}},
            'required': ['action', 'value']},
    timeout=60,
    untrusted=False,
    category='egress',
)
async def _handle_egress_rule(args):
    argv = egress.rule_args(args["action"], args["value"])
    st = await egress.ctl(*argv)
    return {k: v for k, v in st.items() if not k.startswith("_")} or {"result": st["_raw"]}


@tool(
    'egress_logs',
    description='Tail the egress logs: conn (kernel log of every new connection and drop), dns (every query '
                'and answer), http (one JSON line per HTTP(S) flow from the proxy, incl. blocked and TLS '
                'failures such as pinning). Optional case-insensitive substring filter.',
    schema={'type': 'object',
            'properties': {'source': {'type': 'string', 'enum': ['conn', 'dns', 'http'], 'default': 'conn'},
                           'lines': {'type': 'integer', 'minimum': 1, 'maximum': 2000, 'default': 50},
                           'contains': {'type': 'string', 'maxLength': 200}},
            'required': []},
    timeout=60,
    category='egress',
)
async def _handle_egress_logs(args):
    st = await egress.status()
    data = egress.data_dir(st)
    src = args.get("source", "conn")
    path = os.path.join(data, "logs", egress.LOG_FILES[src])
    rows = egress.tail_lines(path, lines=args.get("lines", 50), contains=args.get("contains"))
    return "=== egress {} log: {} ({} lines) ===\n{}".format(src, path, len(rows), "\n".join(rows) or "(empty)")


@tool(
    'egress_export_pcap',
    description='Export captured VM traffic as a pcapng under the egress data dir (an allowed download root). '
                'Default: the current capture session. Narrow with since_minutes or start/end (ISO-8601, local '
                'time if no offset) and a Wireshark display_filter. With decrypt_tls (default) the proxy\'s TLS '
                'keys are embedded, so Wireshark shows intercepted HTTPS decrypted. Returns path, sha256, packet '
                'count, IP conversations and the DNS/SNI/Host names seen.',
    schema={'type': 'object',
            'properties': {'since_minutes': {'type': 'integer', 'minimum': 1, 'maximum': 100000},
                           'start': {'type': 'string', 'description': 'ISO-8601, e.g. 2026-12-12T13:05:00'},
                           'end': {'type': 'string', 'description': 'ISO-8601'},
                           'display_filter': {'type': 'string', 'maxLength': 500,
                                              'description': 'Wireshark display filter, e.g. "ip.addr==1.2.3.4 or dns"'},
                           'decrypt_tls': {'type': 'boolean', 'default': True},
                           'all_sessions': {'type': 'boolean', 'default': False,
                                            'description': 'Search every capture session, not only the current one'},
                           'name': {'type': 'string', 'description': 'Output file name (letters, digits, ._-)'}},
            'required': []},
    timeout=600,
    category='egress',
)
async def _handle_egress_export_pcap(args):
    st = await egress.status()
    start = egress.parse_time(args.get("start"), "start")
    end = egress.parse_time(args.get("end"), "end")
    if args.get("since_minutes"):
        if start is not None:
            raise ToolError("give since_minutes or start, not both")
        start = _dt.datetime.now().astimezone() - _dt.timedelta(minutes=args["since_minutes"])
    if start and end and end <= start:
        raise ToolError("end must be after start")
    all_sessions = bool(args.get("all_sessions")) or (st.get("pcap_session") in (None, "", "-") and start is not None)
    return await egress.export_pcap(st, start=start, end=end, display_filter=args.get("display_filter"),
                                    decrypt_tls=args.get("decrypt_tls", True), name=args.get("name"),
                                    all_sessions=all_sessions)
