# FlareVM MCP Server

[![CI](https://github.com/zixuantemp/flarevm-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/zixuantemp/flarevm-mcp/actions/workflows/ci.yml)
[![Tools](https://img.shields.io/badge/MCP%20tools-66-blue)](docs/TOOLS.md)
[![Python](https://img.shields.io/badge/python-3.10%2B-brightgreen)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

An [MCP](https://modelcontextprotocol.io/) server that lets an AI agent (Claude Code or any MCP
client) drive an **isolated, air-gapped [FlareVM](https://github.com/mandiant/flare-vm)** from a
Linux analyst host. Static triage, detonation with monitoring, unpacking, debugging, Frida and IDA
Pro — 66 tools behind one interface, with the malware never leaving the VM.

```
Claude / MCP client ──stdio──▶ flarevm-mcp (Kali) ──WinRM 5985──▶ FlareVM (Windows, offline by default)
                                        └──SMB KaliShare──▶  files > 8 KB
                                        └──HTTP JSON-RPC───▶  IDA :13337 · WinDbg :13338 (VM-local)

Optional, per analysis (egress_start):
FlareVM ──default route──▶ Kali gateway: nftables firewall · Suricata inline · dnsmasq · mitmweb · INetSim
                                        └──▶ per connection: drop · reject · simulate (fakes) · allow (real internet)
```

## Quick start

```bash
git clone https://github.com/zixuantemp/flarevm-mcp.git && cd flarevm-mcp
pip install -e .            # deps: mcp, pywinrm, keyring, requests
python3 flarevm_setup.py            # stores the VM password in your keyring, enables WinRM + the
                            # SMB share on the VM, writes .env, prints the MCP client snippet
```

Then paste the printed snippet into `~/.claude.json` (or a project `.mcp.json`) and run
`check_connection` from your client. Prefer a manual route? See
[docs/INSTALLATION.md](docs/INSTALLATION.md).

The only required setting is the VM address, `FLAREVM_HOST` — there is deliberately no default.
Copy [`.env.example`](.env.example) to `.env` or pass it in the client's `env` block.
All settings: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Documentation

| Doc | What it covers |
|-----|----------------|
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Requirements, install paths (setup script · pip · Docker), preparing the VM, registering the MCP client, verifying |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Every environment variable, `.env`, credentials, lab-network layout, FakeNet host protection, the firewalled network gateway |
| [docs/USAGE.md](docs/USAGE.md) | Analysis workflows, the bundled prompts / resources / skills, safety rules |
| [docs/TOOLS.md](docs/TOOLS.md) | Reference for all 66 MCP tools |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Symptoms → causes → fixes |
| [resources/tools-reference.md](resources/tools-reference.md) | The Windows binaries the tools call on the VM, and their paths |
| [SECURITY.md](SECURITY.md) | Threat model, credential handling, reporting a vulnerability |

## MCP capabilities

- **66 tools** — connection & transfer, static analysis, monitoring & detonation, FakeNet, a firewalled network gateway (drop / reject / simulate / allow, Suricata inline, pcap export),
  memory/injection scanning, unpacking, x64dbg/WinDbg, Frida, IDA Pro, and composite workflows.
- **5 prompts** — `triage_unknown_sample`, `behavioral_analysis`, `unpack_workflow`,
  `injection_hunt`, `persistence_audit_report`.
- **5 resources** — `flarevm://tools/inventory`, `flarevm://config/fakenet-default`,
  `flarevm://docs/yara-rules`, `flarevm://docs/cheatsheet`, `flarevm://status/connection`.
- **3 Claude Code skills** in [`skills/`](skills/) — `triage-malware-sample`,
  `incident-response-windows`, `automated-unpacking`.

## Network for samples

The VM is offline by default. When a sample needs a network, pick one per analysis:

| Option | How | What the sample sees |
|--------|-----|----------------------|
| Offline | nothing to do | every connection fails |
| FakeNet on the VM | `fakenet_start` / `fakenet_stop` | fake services answered inside the VM |
| Gateway, `isolated` | `egress_start(profile="isolated")` | nothing leaves, but every attempt is logged and captured on Kali |
| Gateway, `simulated` | `egress_start(profile="simulated")` | fake DNS/HTTP(S)/SMTP/FTP/… answered on Kali, out of the sample's reach |
| Gateway, `internet` | `egress_start(profile="internet")` | real internet through NAT; decrypted, logged and captured |

With the gateway, `fw_rule` mixes these per destination (for example: allow one C2 domain, simulate
everything else, reject SMB), `fw_test` dry-runs a destination, `egress_export_pcap` exports the
traffic as pcapng with TLS keys embedded, and `egress_stop` reverts the VM. The LAN, IPv6, QUIC and
DNS-over-TLS are always blocked, and if the inline Suricata stops, the VM is offline (fail closed).
FakeNet and the gateway never run together. Setup and details:
[CONFIGURATION.md → Controlled network and firewall](docs/CONFIGURATION.md#controlled-network-and-firewall-through-the-analyst-host).

## Security in one paragraph

The analyst host is trusted and never executes samples; the VM is hostile and assumed compromised
after any detonation — snapshot before, revert after. WinRM uses NTLM (message-level encryption,
no Basic auth) over HTTP, or HTTPS with certificate validation if you configure a listener; either
way the VM sits on an isolated host-only network and port 5985/5986 must never be exposed beyond
it. FakeNet's `HostBlackList` shields the analyst host's own control traffic; the optional gateway
starts isolated, never routes to the LAN, and fails closed. Every value sent to
the VM is quoted, every result is hash-checked or wrapped as untrusted, and tampered tool binaries
are refused. Full model: [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. CI runs import/registration checks, `ruff`, and `bandit`
on every push; keep `docs/TOOLS.md` in sync when adding a tool (see the note at the end of that file).

## License

[MIT](LICENSE) — © 2026 zixuantemp.

## Hardening (1.2.0)

The tool assumes the VM is hostile. Highlights — details in `SECURITY.md` and `docs/CONFIGURATION.md`:

- NTLM (or HTTPS) WinRM; SMB password never on a command line; no default credentials.
- Every client value is quoted before it reaches PowerShell; VM output is sanitised and wrapped in an
  `UNTRUSTED VM OUTPUT` envelope so a sample's strings cannot pose as instructions.
- `verify_tools` records SHA256s of the analysis binaries on a clean snapshot and blocks tools whose binary changed.
- Staged scripts are hash-verified and deleted in the same PowerShell invocation; transfers are SHA256-verified both ways.
- Circuit breaker + concurrency cap + output cap keep the server responsive when the VM hangs or floods.
- `vm_health` / `vm_snapshot` report and restore VM state; detonation tools refuse a dirty VM unless acknowledged.
- Kali-side path allow-lists for uploads and downloads.

After provisioning a clean snapshot run `verify_tools(record=true)` once, then revert to that snapshot.
