# FlareVM MCP Cheatsheet

## Quick triage (5 commands)
```
check_connection
upload_file kali_path=/tmp/sample.bin remote_path=C:\temp\sample.bin
die_analyze C:\temp\sample.bin
floss_extract_strings C:\temp\sample.bin --min 6
capa_analyze C:\temp\sample.bin
yara_scan C:\temp\sample.bin --rules C:\Tools\yara\rules
```

## Detonation
```
fakenet_start
procmon_start --filter pid=<PID>
regshot_snapshot action=first
execute_with_monitoring C:\temp\sample.bin --timeout 60
procmon_stop
fakenet_stop
regshot_snapshot action=second
regshot_snapshot action=compare
```

## Unpacking
```
die_analyze C:\temp\sample.bin                 # identify packer
unpack_detect_and_try C:\temp\sample.bin       # UPX auto
pe_sieve_scan --pid <RUNNING_PID>              # dump from memory
x64dbg_launch_gui C:\temp\sample.bin           # manual unpack
```

## Injection hunt
```
injection_scan_all
list_processes
pe_sieve_scan --pid <PID> --detail
```

## Persistence audit
```
persistence_audit
list_scheduled_tasks
list_services --filter unsigned
```

## Network
```
wireshark_capture action=start duration=60 output_path=C:\temp\out.pcap   # tshark on the VM
fakenet_start / fakenet_stop                                               # fakes inside the VM
egress_start profile=simulated|isolated|internet                           # firewalled gateway on Kali
fw_rule op=add action=allow to=["c2.example.com"] proto=tcp ports=[443]
fw_rule op=add action=reject proto=tcp ports=[445,3389]
fw_test name=c2.example.com port=443                                       # dry run
egress_logs source=conn|dns|http|ids
egress_export_pcap since_minutes=15                                        # pcapng + TLS keys
egress_rule action=mode value=cut                                          # kill switch
egress_stop                                                                # revert the VM
```

## .NET decompilation
```
dnspy_decompile C:\temp\sample.exe --output C:\temp\src
```

## YARA
```
yara_scan <file> --rules <dir>          # default: C:\Tools\yara\rules
```

## Common tool flags
| Tool       | Useful flags                       |
|------------|------------------------------------|
| die        | `-j` JSON, `-d` deep, `-r` recursive |
| floss      | `-n 6` min len, `--no-static-strings` |
| capa       | `-j` JSON, `-vv` verbose, `--shellcode` |
| yara       | `-r` recursive, `-s` show strings  |
| pe-sieve   | `/pid N /imp 3 /shellc 3 /data 3`  |
| autorunsc  | `-a *` all, `-h` hashes, `-c` CSV  |
| tshark     | `-i N -a duration:60 -w out.pcap`  |

## Flag detection regex
```
[A-Z]{3,6}\{[a-zA-Z0-9_!@#$%^&*]+\}
flag\{.*?\}
ctf\{.*?\}
```

## File transfer
- Upload: SMB share `\\<flarevm-ip>\KaliShare` -> `C:\Share`
- Download: same share, reverse direction

## Safety reminders
- Always snapshot the FlareVM before detonation.
- Pick the network before detonating: offline, FakeNet, or the gateway (`isolated` / `simulated`);
  use `internet` or allow rules only when the sample is meant to reach the real internet.
- Never copy a sample out of `C:\temp` unencrypted.
