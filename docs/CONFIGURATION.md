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
server only ever needs the analyst host and the VM to see each other. When a sample needs a network,
the analyst host can act as a firewalled gateway on this same segment for the duration of one
analysis (see [Controlled network and firewall](#controlled-network-and-firewall-through-the-analyst-host));
the VM never gets a second adapter or a route to the LAN.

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

## Controlled network and firewall (through the analyst host)

The `egress_*` and `fw_*` tools put the VM behind a firewall on the analyst host that decides, per
new connection, whether it is **dropped**, **rejected**, **simulated** (answered by local fakes) or
**allowed** (real internet). Nothing changes on the hypervisor: the VM keeps its host-only adapter
and gets a default route and DNS pointing at the analyst host.

### Layers

| Layer | What it does |
|-------|--------------|
| Baseline (nftables, always) | Private/CGNAT/link-local/multicast destinations, IPv6, QUIC (UDP 443), DoT (853) and unsolicited inbound dropped; no rule can open them. |
| Policy chain (nftables, nat/prerouting) | Runs once per new connection: CIDR rules, the per-rule address sets dnsmasq fills for allowed (and `strict` blocked) domains, the simulate range, the default. Every decision is logged (`logs/conn.log`, prefix `FLAREVM FW <rule> <action>`). |
| dnsmasq | All DNS from the VM, to any server: blocked names → NXDOMAIN, simulated names → `198.18.0.1`, allowed names → resolved upstream into the rule's address set; unlisted names follow the default. Logged in `logs/dns.log`. |
| Suricata 8 (inline, NFQ) | Every VM packet in both directions, original destinations even for redirected flows. Enforces blocked names by TLS SNI / HTTP Host (catches hard-coded IPs) and, with a drop/reject default, TLS/HTTP to domain-allowed addresses whose name is not allowed (shared CDNs). **Fail closed**: no queue bypass, so if Suricata stops the VM is offline. Log: `logs/suricata/eve.json`. |
| mitmweb (transparent) | Simulated HTTP(S) is answered locally with INetSim's fake files by extension (`.exe`, `.png`, …), never contacting the real server (`connection_strategy=lazy`). With `intercept` on, allowed 80/443 is decrypted and interceptable in the UI too. |
| INetSim | Simulated non-HTTP services on the gateway (SMTP, POP3, FTP, IRC, NTP, …); unknown ports reach its catch-all. |
| tcpdump | Full rotating capture of the VM, WinRM excluded; `egress_export_pcap` cuts windows with TLS keys embedded. |

### Policy

```json
{"default": "drop",
 "rules": [
   {"id": "c2",   "action": "allow",    "to": ["evil-c2.com"], "proto": "tcp", "ports": [443]},
   {"id": "tele", "action": "drop",     "to": ["microsoft.com"]},
   {"id": "pay",  "action": "simulate", "to": ["cdn.badstuff.net", "203.0.113.0/24"]},
   {"id": "scan", "action": "reject",   "proto": "tcp", "ports": [445, 3389]}]}
```

* `to`: IPv4 addresses/CIDRs and/or domains (a domain covers all its subdomains); empty = anywhere.
* **Precedence is by action, not order: drop/reject > simulate > allow > default.** Suricata always
  evaluates pass before drop and dnsmasq always picks the longest matching name, so "first rule
  wins" cannot be enforced identically on every layer; "block wins" can.
* A domain block is enforced in DNS and by name (SNI/Host). `strict: true` additionally blocks every
  address the name resolves to (raw TCP to hard-coded IPs; may over-block shared CDNs).
* A simulated domain cannot be narrowed by ports (DNS answers one fake address for every port).
* Profiles in `egress_start` set the default: `isolated` = drop, `simulated` = simulate, `internet`
  = allow, `keep` = as stored. A new policy starts as **isolated**.
* `fw_test` dry-runs a destination; `fw_hits` shows per-rule counters (they restart whenever the
  policy is re-applied), Suricata name-rule alerts and mitmproxy decisions.
* Changes while egress is up are compiled by the root helper with its own root-owned copy of
  `fwpolicy.py` and loaded atomically (nft chain swap, dnsmasq restart, Suricata rule reload); the
  VM's DNS cache is flushed so cached answers cannot bypass new name rules.

`reject` sends a TCP reset / ICMP admin-prohibited. Implementation note (verified live): a reject in
prerouting never produced a reset on the wire, and a reset queued to Suricata never left either, so
the policy chain marks the connection (`ct mark` bits `0xf00`, unused by Tailscale/Docker), the
forward chain rejects it, and the firewall's own resets bypass the queue.

**HTTPS and Windows root certificates.** With `intercept` off, Windows validates real server
certificates and fetches roots it lacks on demand from `ctldl.windowsupdate.com` (CAPI2 events
4100/4101 in the Application log). Under a drop/simulate default that fetch fails and the failure
is cached, so an *allowed* HTTPS site can fail (curl exit 77) until Windows retries. Keep `intercept`
on (the VM trusts the proxy's CA locally), allow `ctldl.windowsupdate.com`, or bake the roots into
the clean snapshot while online (`certutil -generateSSTFromWU roots.sst`, then import).

### Install once

Root-owned copies; the repo stays user-writable, so sudo never points into it:

```bash
sudo apt install nftables dnsmasq mitmproxy tcpdump conntrack tshark suricata inetsim python3-yaml
sudo scripts/egress/install-egress.sh <VM-IP> [user]
```

This installs `/usr/local/sbin/flarevm-egressctl` and, in `/usr/local/share/flarevm-egress/`, the
mitmproxy addon and `fwpolicy.py`; writes `/etc/flarevm-egress.conf` (VM, user, optional
GW/IN/OUT/DATA/ports, `INETSIM=yes`, `EXTRA_RULES` for e.g. ET Open: about +500 MB and a 20 s
start); disables the distro dnsmasq/suricata/inetsim services; and adds one sudoers rule,
`<user> ALL=(root) NOPASSWD: /usr/local/sbin/flarevm-egressctl`. The helper re-validates every
argument, refuses a config that is not root-owned or a policy file that is a symlink or not owned by
the user, loads the filter in `cut` mode, starts Suricata and waits for it before queueing any
packet, and only then opens the path. Re-run the installer after changing `scripts/egress/` or
`flarevm_mcp/fwpolicy.py`.

| Variable | Default | Meaning |
|----------|---------|---------|
| `FLAREVM_EGRESS_CTL` | `/usr/local/sbin/flarevm-egressctl` | Helper path |
| `FLAREVM_EGRESS_SUDO` | `true` | Run the helper with `sudo -n` |
| `FLAREVM_EGRESS_CTL_TIMEOUT` | `60` | Seconds per helper call |

Docker hosts: Docker sets the iptables FORWARD policy to DROP; the helper adds its two accept rules
to `DOCKER-USER` (or `FORWARD` without Docker). Everything is runtime-only: after a reboot of either
machine, run `egress_start` again. FakeNet and the gateway never run together: `egress_start`
refuses while FakeNet is active, `fakenet_start` refuses while egress is up (FakeNet passes some
traffic through on purpose, which would reach the real internet). For simulation behind the
gateway use `egress_start(profile="simulated")`.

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
