# FlareVM Tool Reference

Complete listing of every tool the MCP server invokes, with paths and purpose.

## Static analysis

| Tool | Path | What it does |
|------|------|--------------|
| **DIE** | `C:\Tools\die\diec.exe` | Detect packer, compiler, language. Output JSON with `-j`. |
| **FLOSS** | `C:\Tools\FLOSS\floss.exe` | Extract static, stack, decoded, and tight-loop strings. |
| **CAPA** | `C:\Tools\capa\capa.exe` | Identify program capabilities via rule matching (MITRE ATT&CK). |
| **YARA** | `C:\Tools\yara\yara64.exe` | Pattern-match samples against rule sets. |
| **Strings** (Sysinternals) | `C:\Tools\sysinternals\strings.exe` | ASCII / Unicode strings dump. |
| **dnSpy console** | `C:\Tools\dnSpy\dnSpy.Console.exe` | Decompile .NET assemblies to C#. |

## Behavioral / monitoring

| Tool | Path | What it does |
|------|------|--------------|
| **ProcMon** | `C:\Tools\sysinternals\Procmon.exe` | Capture process / file / registry / network events to PML. |
| **Autorunsc** | `C:\Tools\sysinternals\autorunsc.exe` | Enumerate every persistence location on Windows. |
| **FakeNet-NG** | `C:\Tools\fakenet\fakenet.exe` | Sinkhole DNS, HTTP, HTTPS; respond with canned content. |
| **TShark** | `C:\ProgramData\chocolatey\bin\tshark.exe` | CLI Wireshark; capture and dissect PCAP. |
| **Regshot** | (PowerShell-based snapshot) | Diff registry before/after detonation. |

## Analyst-host network gateway

Not on the VM: the `egress_*` / `fw_*` tools run these on the analyst host, installed by
`scripts/egress/install-egress.sh` and started on demand by the root helper
`/usr/local/sbin/flarevm-egressctl`.

| Component | Where | What it does |
|-----------|-------|--------------|
| **nftables** | table `inet flarevm` | Baseline (LAN, IPv6, QUIC, DoT, unsolicited inbound always dropped) and the per-connection policy chain. |
| **Suricata 8** | inline via NFQ, runs as the server's user | Inspects every VM packet, fails closed; enforces names by TLS SNI / HTTP Host; `logs/suricata/eve.json`. |
| **dnsmasq** | gateway `:53` | All VM DNS: NXDOMAIN, a fake `198.18.0.1`, or the real answer per rule. |
| **mitmweb** | gateway `:18080`, UI `127.0.0.1:8082` | Fake HTTP(S) answers for `simulate`; optional decryption and interactive interception. |
| **INetSim** | gateway, standard ports + catch-all on 1 | Fake SMTP, POP3, FTP, IRC, NTP, … for `simulate`. |
| **tcpdump** | VM-facing interface | Full rotating pcap of the VM (WinRM excluded); `egress_export_pcap`. |

## Memory / injection

| Tool | Path | What it does |
|------|------|--------------|
| **PE-sieve** | `C:\Tools\pe-sieve\pe-sieve64.exe` | Scan a process for in-memory PE anomalies; dump implants. |
| **Hollows Hunter** | `C:\Tools\hollows_hunter\hollows_hunter64.exe` | System-wide PE-sieve sweep. |

## Unpacking / debugging

| Tool | Path | What it does |
|------|------|--------------|
| **UPX** | `C:\Tools\upx\upx.exe` | Pack / unpack UPX-compressed binaries. |
| **x64dbg** | `C:\ProgramData\chocolatey\bin\x64dbg.exe` | x86/x64 ring-3 debugger (GUI). |
| **NirCmd** | `C:\Tools\nircmd.exe` | GUI automation helper (close windows, send keys). |

## IDA Pro proxy

The server proxies a subset of calls to an IDA MCP plugin running on FlareVM
at `http://localhost:13337` (JSON-RPC). Tools include `ida_decompile`,
`ida_list_functions`, `ida_get_xrefs_to`, etc.

## Adding a new tool

1. Add the path to `TOOL_PATHS` in `server.py`.
2. Add a `Tool(...)` entry in `list_tools()`.
3. Implement `_handle_<name>(args)` and dispatch in `call_tool()`.
4. Document the flags in this file and `cheatsheet.md`.
