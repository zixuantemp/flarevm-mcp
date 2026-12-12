---
name: behavioral_analysis
description: Detonation walkthrough with a chosen network (FakeNet or the firewalled gateway), ProcMon, and Regshot.
arguments:
  - name: sample_path
    description: Path to sample on Kali host
    required: true
  - name: duration
    description: Detonation duration (seconds)
    required: false
---

Perform behavioral (dynamic) analysis of `{sample_path}` for `{duration}` seconds.

## Workflow

1. `check_connection` and confirm FlareVM snapshot is clean.
2. `upload_file` to `C:\temp\sample.bin`.
3. Choose the sample's network, then start collectors:
   - either `fakenet_start` (fakes inside the VM),
   - or the gateway: `egress_start(profile="simulated")` (or `"isolated"`; `"internet"` only if the
     sample is meant to reach the real internet), refined with `fw_rule`.
     Never both.
   - `procmon_start` with filter on the sample's PID.
   - `regshot_snapshot(action="first")`.
4. `execute_with_monitoring` to detonate the sample.
5. Stop collectors: `procmon_stop`, `regshot_snapshot(action="second")` then `(action="compare")`, and `fakenet_stop` or (gateway)
   `egress_logs` + `fw_hits` + `egress_export_pcap`, then `egress_stop`.
6. `download_file` artifacts (PML, regshot diff, FakeNet PCAP) to Kali; the gateway's pcap is
   already on Kali.
7. Summarize: network IOCs, persistence, file/registry mutations, child processes.

## Example output

```
Duration: 30s
Network: 3 DNS queries, 2 HTTP POSTs to evil[.]example
Persistence: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater
File drops: %APPDATA%\Updater\svc.exe (copy of self)
Child processes: cmd.exe /c whoami, powershell -enc ...
```
