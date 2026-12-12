# Configuration

Everything is read from the environment of the server process. Precedence:

1. variables already in the process environment (the MCP client's `env` block, `export`, Docker `-e`);
2. a `.env` file **next to `server.py`** — loaded at import, never overriding (1);
3. built-in defaults (where one exists).

No source edits are ever required. `flarevm_setup.py` writes `.env` for you; a template is in
[`.env.example`](../.env.example). `.env` is git-ignored.

## Variables

| Variable | Required | Default | Purpose |
|----------|----------|---------|---------|
| `FLAREVM_HOST` | **yes** | — | VM IP on the lab network. The server refuses to start without it; a hardcoded default would fail as a silent WinRM timeout whenever the subnet changes. |
| `FLAREVM_USER` | no | `xtemp` | Windows account for WinRM and SMB. |
| `FLAREVM_PASSWORD` | no | keyring, else `infected` | See [Credentials](#credentials). |
| `FLAREVM_SMB_SHARE` | no | `KaliShare` | Share name on the VM used for files > 8 KB. |
| `FLAREVM_SMB_LOCAL_PATH` | no | `C:\Share` | Directory backing that share on the VM. |
| `KALI_IP` | no | auto | Analyst-host IP written to FakeNet's `HostBlackList`. Auto-detected as the local address that routes to `FLAREVM_HOST`. Override only if the wrong interface is picked. |
| `WINDBG_MCP_PORT` | no | `13338` | WinDbg MCP proxy port on the VM. |

## Credentials

The password is resolved in this order: `FLAREVM_PASSWORD` env → OS keyring (service `flarevm`,
username = `FLAREVM_USER`) → the FlareVM default `infected`.

Use the keyring. `flarevm_setup.py` stores it; by hand:

```bash
python3 -c "import keyring; keyring.set_password('flarevm', 'xtemp', 'your-password')"
```

The password is never logged, echoed, or returned in a tool response. If you cannot use a keyring
(Docker), pass `FLAREVM_PASSWORD` explicitly.

## Lab network

The VM is **air-gapped by design**: an isolated host-only network, no default gateway, no DNS. The
server only ever needs the analyst host and the VM to see each other.

```
analyst host  eth1  192.168.167.50/24  ──host-only VMnet──  FlareVM  192.168.167.10/24  (no GW, no DNS)
```

- Put `FLAREVM_HOST` on that segment. Give the VM a static address; dynamic-DNS or DHCP leases
  drift and turn into "VM busy" timeouts.
- Keep the segment's subnet distinct from any real LAN the analyst host is bridged to —
  overlapping subnets silently misroute WinRM.
- WinRM is NTLM over HTTP (5985) by default — NTLM encrypts the message body, but the isolation is
  still what keeps the channel private. Never expose 5985/5986 beyond the lab segment; use
  `FLAREVM_WINRM_SCHEME=https` + `FLAREVM_CA_BUNDLE` if you want TLS as well.

## FakeNet host protection

`fakenet_start` writes a FakeNet-NG config whose `HostBlackList` is the analyst host's IP, so the
VM never intercepts the server's own WinRM/SMB traffic. That IP is determined as:

1. the remote address of the live WinRM session, asked from the VM side (authoritative);
2. else `KALI_IP`;
3. else the local address the analyst host would route to `FLAREVM_HOST`;
4. else the tool fails rather than write an unsafe config.

FakeNet-NG only diverts packets the Windows stack actually emits. Because the VM has no gateway,
`fakenet_start` adds a dead default route derived from the VM's own address (`x.x.x.1`). It also
adds a **permanent ARP entry** for that gateway with a fake MAC (`02-00-5E-FA-CE-01`): without it
the gateway never resolves, and Windows drops every SYN with a local ICMP host-unreachable before
the diverter sees it. DNS is pointed at the VM itself if none is set. All three changes go in
ActiveStore only, are recorded in `C:\temp\mcp_netstate_fakenet.txt`, and are reverted by
`fakenet_stop`. Nothing you configured yourself is touched. The generated config sets
`RedirectAllTraffic: Yes`; without it SYNs to foreign IPs are logged but never redirected.

## Controlled egress (internet through the analyst host)

The `egress_*` tools give the VM internet access that the analyst host fully controls. Nothing
changes on the hypervisor: the VM keeps its host-only adapter and gets a default route and DNS
pointing at the analyst host, which NATs it out of its own internet-facing interface.

| Layer | What it does |
|-------|--------------|
| nftables (`table inet flarevm`) | Private/CGNAT/link-local/multicast destinations, IPv6, QUIC (UDP 443), DoT (853) and unsolicited inbound are always dropped. Every new connection and every drop is logged (`logs/conn.log`). Modes: `open`, `allowlist`, `cut` (kill switch, also kills open connections). VM → analyst-host services are closed except DNS. |
| dnsmasq | Every DNS query from the VM, to any server, is redirected here and logged (`logs/dns.log`); `blockdomain` sinkholes to `0.0.0.0`. |
| mitmweb (transparent) | TCP 80/443 is intercepted: decrypted (the mitmproxy CA is put in the VM's `LocalMachine\Root`), interceptable / editable / droppable in the web UI on `127.0.0.1:8082`, saved to `logs/flows.mitm`, one JSON line per flow in `logs/http.jsonl`. TLS keys go to `logs/sslkeylog.txt`. |
| tcpdump | Full rotating capture of the VM (`logs/pcap/<session>/`, 100 MB × 50), WinRM excluded. Files belong to the server's user, so `egress_export_pcap` needs no privilege. |

`egress_export_pcap` merges the ring, cuts a time window, applies an optional Wireshark display
filter and (by default) embeds the proxy's TLS keys, so Wireshark shows intercepted HTTPS decrypted
with no extra configuration. Exports land in `<data>/exports/` (an allowed download root), mode 0600.

**Install once** (root-owned copies; the repo stays user-writable, so sudo never points into it):

```bash
sudo apt install nftables dnsmasq mitmproxy tcpdump conntrack tshark
sudo scripts/egress/install-egress.sh <VM-IP> [user]
```

This installs `/usr/local/sbin/flarevm-egressctl` and `/usr/local/share/flarevm-egress/egress_addon.py`,
writes `/etc/flarevm-egress.conf` (VM, user, optional GW/IN/OUT/DATA/ports, auto-detected when empty)
and one sudoers rule, `<user> ALL=(root) NOPASSWD: /usr/local/sbin/flarevm-egressctl`. The helper
re-validates every argument, refuses a config file that is not root-owned, and loads the filter
table in `cut` mode before any accept rule exists (fail closed). Re-run the installer after
changing anything under `scripts/egress/`.

| Variable | Default | Meaning |
|----------|---------|---------|
| `FLAREVM_EGRESS_CTL` | `/usr/local/sbin/flarevm-egressctl` | Helper path |
| `FLAREVM_EGRESS_SUDO` | `true` | Run the helper with `sudo -n` |
| `FLAREVM_EGRESS_CTL_TIMEOUT` | `60` | Seconds per helper call |

Docker hosts: Docker sets the iptables FORWARD policy to DROP; the helper adds its two accept rules
to `DOCKER-USER` (or `FORWARD` without Docker). Everything is runtime-only: after a reboot of either
machine, run `egress_start` again. `egress_start` refuses while FakeNet is active on the VM; run
`fakenet_stop` first (and `egress_stop` before `fakenet_start`).

## Hardening settings (1.2.0)

All optional; defaults in `.env.example`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `FLAREVM_WINRM_SCHEME` / `FLAREVM_WINRM_PORT` | `http` / 5985 | `https` + 5986 to use a TLS listener |
| `FLAREVM_CA_BUNDLE` | — | CA file; with HTTPS enables certificate validation (otherwise a warning is logged) |
| `FLAREVM_MAX_CONCURRENT` | 4 | Concurrent WinRM operations |
| `FLAREVM_MAX_OUTPUT` | 1048576 | Bytes of stdout/stderr kept per call |
| `FLAREVM_READ_TIMEOUT` / `FLAREVM_OPERATION_TIMEOUT` | 60 / 30 | pywinrm HTTP timeouts (read must exceed operation) |
| `FLAREVM_BREAKER_THRESHOLD` / `FLAREVM_BREAKER_COOLDOWN` | 3 / 30 | Failures before failing fast, and for how long |
| `FLAREVM_TOOL_MANIFEST` | `./tool_manifest.json` | Where `verify_tools` reads/writes tool hashes |
| `FLAREVM_STRICT_INTEGRITY` | on if manifest exists | Block tools whose binary hash changed |
| `FLAREVM_ALLOWED_UPLOAD_ROOTS` | `~/Desktop:~/Downloads` | Where `upload_file` may read |
| `FLAREVM_ALLOWED_DOWNLOAD_ROOTS` | `~/Desktop/analysis` | Where `download_file` may write |
| `FLAREVM_VM_ID` | — | `.vmx` path (vmrun), VirtualBox name or libvirt domain for `vm_snapshot` |
| `FLAREVM_SNAPSHOT_LIST_CMD` / `_REVERT_CMD` / `_CREATE_CMD` | — | Custom commands with `{vm}` / `{name}` placeholders |
| `FLAREVM_CLEAN_SNAPSHOT` | `clean` | Snapshot name used by `revert`/`create` |
| `FLAREVM_REQUIRE_CLEAN_SNAPSHOT` | 1 | Detonation guard (`ack_dirty_vm=true` overrides per call) |
| `FLAREVM_REMOTE_TEMP` | `C:\temp` | Staging directory on the VM |

WinRM over HTTPS on the guest (elevated PowerShell):

```powershell
$c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force
netsh advfirewall firewall add rule name="WinRM-HTTPS" dir=in action=allow protocol=TCP localport=5986
Export-Certificate -Cert $c -FilePath C:\Share\flarevm-ca.cer   # then convert to PEM on Kali for FLAREVM_CA_BUNDLE
```
