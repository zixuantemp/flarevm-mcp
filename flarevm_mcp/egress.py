"""Host side of the controlled-egress gateway (scripts/egress/).

The privileged part (nftables, dnsmasq, mitmweb, tcpdump) lives in the root-owned helper
``flarevm-egressctl``, run through ``sudo -n`` with a single NOPASSWD rule; this module only
validates arguments and passes them as argv (never through a shell). Logs and the pcap ring are
owned by the server's user (tcpdump drops privileges), so reading logs and exporting pcaps needs
no privilege at all.
"""
import asyncio
import collections
import datetime as _dt
import glob
import ipaddress  # noqa: F401
import json
import os
import re
import shutil
import tempfile

from . import config, fwpolicy
from .registry import ToolError
from .transfer import check_local_path, sha256_file

MODES = ("open", "cut")
RULE_ACTIONS = ("mode", "intercept", "hostaccess")
_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
LOG_FILES = {"conn": "conn.log", "dns": "dns.log", "http": "http.jsonl", "ids": "suricata/eve.json"}


# ── argument validation (the helper validates again as root) ─────────────────
def rule_args(action, value):
    """Live switches only; destinations are firewall-policy rules (fw_rule)."""
    if action not in RULE_ACTIONS:
        raise ToolError("action must be one of {} (IP/domain rules are managed with fw_rule)".format(
            ", ".join(RULE_ACTIONS)))
    allowed = {"mode": MODES, "intercept": ("on", "off"), "hostaccess": ("open", "closed")}[action]
    if value not in allowed:
        raise ToolError("{} must be one of {}".format(action, ", ".join(allowed)))
    return [action, value]


# ── firewall policy file (owned by the server's user; compiled and applied by the root helper) ──
def read_policy(st):
    """The stored policy, normalised; the safe default (drop everything) if none was written yet."""
    path = st.get("policy_file")
    if not path or not os.path.isfile(path):
        return fwpolicy.normalize_policy({"default": "drop", "rules": []})
    try:
        with open(path, encoding="utf-8") as f:
            return fwpolicy.normalize_policy(json.load(f))
    except (ValueError, fwpolicy.PolicyError) as exc:
        raise ToolError("stored policy {} is invalid: {}".format(path, exc)) from None


def write_policy(st, policy):
    """Validate and atomically write the policy file (0600). Returns the normalised policy."""
    path = st.get("policy_file")
    if not path:
        raise ToolError("helper did not report a policy_file; re-run install-egress.sh")
    norm = fwpolicy.normalize_policy(policy)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".policy-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(fwpolicy.public_policy(norm), f, indent=1)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return norm


def applied_policy(st):
    """What the helper last compiled and loaded (None when never applied)."""
    path = st.get("policy_applied")
    if not path or not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ── privileged helper ────────────────────────────────────────────────────────
def parse_kv(text):
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep and re.match(r"^[a-z_]+$", k):
            out[k] = v.strip()
    return out


async def _exec(argv, timeout):
    proc = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise ToolError("{} timed out after {}s".format(os.path.basename(argv[0]), timeout)) from None
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def ctl(*args):
    """Run the root helper; returns its key=value output as a dict (plus ``_raw``)."""
    if not os.path.isfile(config.EGRESS_CTL):
        raise ToolError("Egress helper not installed ({}). Install once with: "
                        "sudo scripts/egress/install-egress.sh <VM-IP>".format(config.EGRESS_CTL))
    argv = (["sudo", "-n"] if config.EGRESS_SUDO else []) + [config.EGRESS_CTL] + [str(a) for a in args]
    rc, out, err = await _exec(argv, config.EGRESS_CTL_TIMEOUT)
    if rc != 0:
        msg = (err or out).strip()
        if "password is required" in msg or "a terminal is required" in msg:
            msg += " (the sudoers rule from install-egress.sh is missing)"
        raise ToolError("flarevm-egressctl {} failed: {}".format(" ".join(args), msg))
    d = parse_kv(out)
    d["_raw"] = out.strip()
    return d


async def status():
    return await ctl("status")


def data_dir(st):
    d = st.get("data")
    if not d or not os.path.isdir(d):
        raise ToolError("egress data directory not found ({!r}); has egress ever been started?".format(d))
    return d


# ── logs ─────────────────────────────────────────────────────────────────────
def tail_lines(path, lines=50, contains=None, max_bytes=8 << 20):
    """Last *lines* lines of *path* (only the final *max_bytes* are scanned) that contain *contains*."""
    if not os.path.isfile(path):
        return []
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - max_bytes))
        data = f.read().decode("utf-8", "replace")
    rows = data.splitlines()
    if size > max_bytes and rows:
        rows = rows[1:]  # first line is probably cut
    if contains:
        needle = contains.lower()
        rows = [r for r in rows if needle in r.lower()]
    return list(collections.deque(rows, maxlen=lines))


def log_counts(data):
    """Cheap summary counters over the conn/dns/http logs."""
    logs = os.path.join(data, "logs")
    counts = {"new_connections": 0, "drops": 0, "dns_queries": 0, "http_flows": 0}
    for row in tail_lines(os.path.join(logs, "conn.log"), lines=10 ** 7):
        if "FLAREVM NEW" in row:
            counts["new_connections"] += 1
        elif "FLAREVM DROP" in row:
            counts["drops"] += 1
    counts["dns_queries"] = sum(1 for r in tail_lines(os.path.join(logs, "dns.log"), lines=10 ** 7) if " query[" in r)
    counts["http_flows"] = len(tail_lines(os.path.join(logs, "http.jsonl"), lines=10 ** 7))
    return counts


# ── pcap export ──────────────────────────────────────────────────────────────
def parse_time(value, what):
    if value in (None, ""):
        return None
    try:
        t = _dt.datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        raise ToolError("{} must be an ISO-8601 time, e.g. 2026-12-12T13:05:00".format(what)) from None
    return t.astimezone() if t.tzinfo else t.replace(tzinfo=_dt.datetime.now().astimezone().tzinfo)


def pcap_files(data, session=None, start=None):
    """Ring files to export: one session dir, or all sessions; skip files last written before *start*."""
    base = os.path.join(data, "logs", "pcap")
    pattern = os.path.join(session, "flarevm.pcap*") if session else os.path.join(base, "*", "flarevm.pcap*")
    files = [f for f in glob.glob(pattern) if os.path.isfile(f) and os.path.getsize(f) > 24]
    if start is not None:
        files = [f for f in files if os.path.getmtime(f) >= start.timestamp()]
    return sorted(files, key=os.path.getmtime)


def _need(tool):
    path = shutil.which(tool)
    if not path:
        raise ToolError("{} not found on the analyst host (apt install tshark)".format(tool))
    return path


async def _run_checked(argv, what, timeout=600, ok_codes=(0,)):
    rc, out, err = await _exec(argv, timeout)
    if rc not in ok_codes:
        raise ToolError("{} failed (exit {}): {}".format(what, rc, (err or out).strip()[:800]))
    return out, err


async def export_pcap(st, start=None, end=None, display_filter=None, decrypt_tls=True,
                      name=None, all_sessions=False):
    data = data_dir(st)
    session = None if all_sessions else (st.get("pcap_session") if st.get("pcap_session") not in (None, "", "-") else None)
    if start is None and end is None and session is None and not all_sessions:
        raise ToolError("no current capture session; pass start/since_minutes or all_sessions=true")
    files = pcap_files(data, session=session, start=start)
    if not files:
        raise ToolError("no captured packets in the requested range")
    if name is None:
        name = "flarevm-" + _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    if not _NAME_RE.match(name):
        raise ToolError("name may only contain letters, digits, '.', '_' and '-' (max 80)")
    if not name.endswith(".pcapng"):
        name += ".pcapng"
    out_dir = os.path.join(data, "exports")
    os.makedirs(out_dir, exist_ok=True)
    final = check_local_path(os.path.join(out_dir, name), config.ALLOWED_DOWNLOAD_ROOTS, what="export path")

    mergecap, editcap, tshark = _need("mergecap"), _need("editcap"), _need("tshark")
    work = tempfile.mkdtemp(prefix="flarevm-egress-")
    notes = []
    secrets = False
    try:
        cur = os.path.join(work, "merged.pcapng")
        # The newest ring file is still being written; a cut-short last packet is not fatal.
        _, err = await _run_checked([mergecap, "-F", "pcapng", "-w", cur] + files, "mergecap", ok_codes=(0, 2))
        if "cut short" in err:
            notes.append("last packet of the live ring file was cut short and skipped")
        if start is not None or end is not None:
            nxt = os.path.join(work, "window.pcapng")
            argv = [editcap, "-F", "pcapng"]
            if start is not None:
                argv += ["-A", "{:.6f}".format(start.timestamp())]
            if end is not None:
                argv += ["-B", "{:.6f}".format(end.timestamp())]
            await _run_checked(argv + [cur, nxt], "editcap (time window)")
            cur = nxt
        if display_filter:
            nxt = os.path.join(work, "filtered.pcapng")
            keylog = os.path.join(data, "logs", "sslkeylog.txt")
            argv = [tshark, "-n", "-r", cur, "-Y", display_filter, "-F", "pcapng", "-w", nxt]
            if os.path.isfile(keylog):  # lets filters such as http.host match decrypted traffic
                argv[1:1] = ["-o", "tls.keylog_file:" + keylog]
            await _run_checked(argv, "tshark display filter")
            cur = nxt
        keylog = os.path.join(data, "logs", "sslkeylog.txt")
        if decrypt_tls:
            if os.path.isfile(keylog) and os.path.getsize(keylog) > 0:
                nxt = os.path.join(work, "secrets.pcapng")
                await _run_checked([editcap, "--inject-secrets", "tls," + keylog, cur, nxt], "editcap (inject TLS keys)")
                cur = nxt
                secrets = True
            else:
                notes.append("no TLS key log yet (intercept off, or no TLS traffic): exported without secrets")
        shutil.move(cur, final)
        os.chmod(final, 0o600)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    info = await summarize_pcap(final, keylog if decrypt_tls else None)
    info.update({"path": final, "size": os.path.getsize(final), "sha256": sha256_file(final),
                 "source_files": len(files), "tls_secrets_embedded": secrets,
                 "notes": notes})
    return info


async def summarize_pcap(path, keylog=None):
    tshark, capinfos = _need("tshark"), shutil.which("capinfos")
    info = {}
    if capinfos:
        _, out, _ = await _exec([capinfos, "-M", "-c", "-a", "-e", path], 120)
        for line in out.splitlines():
            k, sep, v = line.partition(":")
            if sep and k.strip() in ("Number of packets", "Earliest packet time", "Latest packet time"):
                info[k.strip().lower().replace(" ", "_")] = v.strip()
    _, conv, _ = await _exec([tshark, "-n", "-r", path, "-q", "-z", "conv,ip"], 300)
    info["ip_conversations"] = "\n".join(conv.strip().splitlines()[:30])
    argv = [tshark, "-n", "-r", path, "-T", "fields", "-E", "separator=|",
            "-e", "dns.qry.name", "-e", "tls.handshake.extensions_server_name", "-e", "http.host",
            "-Y", "(dns.flags.response == 0) or (tls.handshake.type == 1) or http.request"]
    if keylog and os.path.isfile(keylog):
        argv[1:1] = ["-o", "tls.keylog_file:" + keylog]
    _, names, _ = await _exec(argv, 300)
    seen = collections.Counter(n for line in names.splitlines() for n in line.split("|") if n)
    info["names"] = [{"name": n, "count": c} for n, c in seen.most_common(40)]
    return info
