#!/usr/bin/env python3
"""Herdr memory guard. Python 3.11+, Linux pidfds, no third-party packages."""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from collections import Counter, deque

PLUGIN = "0xarchiviste.herdr-memory-guard"
MIB = 1024 * 1024
SAFE_STATES = {"idle", "done"}
SHELLS = {"bash", "zsh", "fish", "sh", "dash"}
AGENTS = {"claude", "codex", "opencode"}
RPC_MAX_BYTES = 2 * MIB
DEFAULTS = {
    "enabled": False,
    "interval_seconds": 30,
    "pressure_idle_seconds": 1800,
    "recent_work_seconds": 3600,
    "quiet_seconds": 180,
    "resolved_shell_seconds": 86400,
    "max_actions_per_cycle": 3,
    "min_reclaim_mib": 64,
    "available_percent": 20,
    "recovery_percent": 25,
    "host_available_percent": 15,
    "host_recovery_percent": 20,
    "psi_some_avg10": 10,
    "runaway_sample_seconds": 5,
    "runaway_min_rss_mib": 4096,
    "runaway_growth_mib_per_second": 256,
    "codex_app_server_max_rss_mib": 8192,
    "early_warning_available_percent": 30,
    "early_warning_cooldown_seconds": 3600,
    "terminate_runaway": False,
    "herdr_timeout_seconds": 1,
    "max_cpu_percent": 2,
    "projects_root": "~/.herdr-projects",
    "managed_threads_only": True,
    "protected_panes": [],
    "protected_projects": [],
    "checkpoint_limit_mib": 256,
    "max_checkpoints": 1000,
    "sample_windows_host": True,
    "close_resolved_shells": True,
    "failure_backoff_seconds": 300,
    "failure_backoff_max_seconds": 86400,
    "notify_coordinators": True,
    "herdr_projects_bin": "herdr-projects",
}
# Accepted so older config files still load, but they no longer do anything.
DEPRECATED = {
    "idle_seconds": "hibernation now requires real memory pressure; there is no idle-only timer",
    "idle_budget_mib": "idle agents holding memory is not memory pressure",
    "protect_coordinators": "coordinators are always protected",
}
# Herdr error codes that will not change by retrying with the same pane state.
PERMANENT_CODES = {"confirmation_required"}
# herdr-projects groups (src/thread.rs::group) whose thread is waiting on the user.
WAITING_GROUPS = {"waiting-on-you": "waiting on you", "ready-for-review": "ready for review",
                  "landing": "landing (approved pull request)"}
ELIGIBLE_GROUPS = {"idle", "resolved"}


class GuardError(RuntimeError):
    def __init__(self, message, permanent=False, code=None):
        super().__init__(message)
        self.permanent = permanent
        self.code = code


def fmt_duration(seconds):
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h{seconds % 3600 // 60:02d}m"
    return f"{seconds // 86400}d{seconds % 86400 // 3600}h"


def fmt_percent(value):
    return f"{value:.1f}".rstrip("0").rstrip(".") + "%"


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix=".guard-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(data, out, indent=2, ensure_ascii=False)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        sync_directory(path.parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError:
        return {} if default is None else default


def config_load(path):
    overrides = read_json(path)
    if not isinstance(overrides, dict) or set(overrides) - set(DEFAULTS) - set(DEPRECATED):
        raise GuardError("Invalid config or unknown setting; automatic actions stopped")
    cfg = DEFAULTS | {k: v for k, v in overrides.items() if k not in DEPRECATED}
    for key, default in DEFAULTS.items():
        value = cfg[key]
        if isinstance(default, bool):
            valid = isinstance(value, bool)
        elif isinstance(default, (int, float)):
            valid = (type(value) in (int, float) and math.isfinite(value) and value > 0)
        else:
            valid = isinstance(value, type(default))
        if not valid:
            raise GuardError(f"Invalid setting: {key}")
    for key in ("protected_panes", "protected_projects"):
        if any(not isinstance(x, str) for x in cfg[key]):
            raise GuardError(f"{key} must contain strings")
    for key in ("available_percent", "recovery_percent", "host_available_percent", "host_recovery_percent",
                "early_warning_available_percent"):
        if cfg[key] >= 100:
            raise GuardError(f"{key} must be below 100")
    if cfg["interval_seconds"] < 5 or cfg["quiet_seconds"] < 30:
        raise GuardError("Minimum interval is 5 seconds; minimum quiet observation is 30 seconds")
    if cfg["runaway_sample_seconds"] < 1 or cfg["herdr_timeout_seconds"] > 5:
        raise GuardError("Runaway sampling must be at least 1 second; Herdr calls are capped at 5 seconds")
    if not cfg["herdr_projects_bin"]:
        raise GuardError("herdr_projects_bin must not be empty")
    if cfg["failure_backoff_max_seconds"] < cfg["failure_backoff_seconds"]:
        raise GuardError("failure_backoff_max_seconds must be at least failure_backoff_seconds")
    if cfg["recovery_percent"] < cfg["available_percent"] or cfg["host_recovery_percent"] < cfg["host_available_percent"]:
        raise GuardError("Recovery thresholds must be at least the pressure thresholds")
    for key in ("max_actions_per_cycle", "max_checkpoints"):
        if type(cfg[key]) is not int:
            raise GuardError(f"{key} must be an integer")
    return cfg


def ignored_settings(path):
    data = read_json(path)
    return sorted(k for k in data if k in DEPRECATED) if isinstance(data, dict) else []


class API:
    def __init__(self, path):
        self.path = str(Path(path).expanduser().absolute())
        self.timeout = DEFAULTS["herdr_timeout_seconds"]

    def call(self, method, **params):
        request_id = "memory-guard"
        # Native resume lets Herdr wait up to eight seconds for the shell.
        timeout = 10 if method == "agent.start" else self.timeout
        deadline = time.monotonic() + timeout
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(timeout)
            conn.connect(self.path)
            conn.settimeout(remaining_time(deadline))
            conn.sendall(json.dumps({"id": request_id, "method": method, "params": params}).encode() + b"\n")
            line = bytearray()
            while True:
                conn.settimeout(remaining_time(deadline))
                chunk = conn.recv(min(65536, RPC_MAX_BYTES + 1 - len(line)))
                if not chunk:
                    raise GuardError(f"Incomplete Herdr response for {method}")
                end = chunk.find(b"\n")
                line.extend(chunk if end < 0 else chunk[:end])
                if len(line) > RPC_MAX_BYTES:
                    raise GuardError("Oversize Herdr response")
                if end >= 0:
                    break
        result = json.loads(line)
        if not isinstance(result, dict):
            raise GuardError(f"Invalid Herdr response for {method}")
        if result.get("id") != request_id or "error" in result or "result" not in result:
            error = result.get("error", "invalid response")
            code = error.get("code") if isinstance(error, dict) else None
            raise GuardError(f"Herdr {method} failed: {str(error)[:300]}", permanent=code in PERMANENT_CODES, code=code)
        return result["result"]

    def server_identity(self):
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(self.timeout)
            conn.connect(self.path)
            pid, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != os.getuid():
            raise GuardError("Herdr socket must belong to the current user")
        proc = read_proc(pid)
        if not proc:
            raise GuardError("Cannot verify Herdr server process")
        return f"{Path('/proc/sys/kernel/random/boot_id').read_text().strip()}:{pid}:{proc.start}"


def remaining_time(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Herdr call timed out")
    return remaining


@dataclasses.dataclass(frozen=True, slots=True)
class Proc:
    pid: int
    ppid: int
    pgrp: int
    session: int
    start: int
    ticks: int
    rss: int
    swap: int
    name: str
    tty: int = 0
    foreground: int = 0


def read_proc(pid, root=Path("/proc"), *, with_swap=True, names=None):
    try:
        folder = root / str(pid)
        if folder.stat().st_uid != os.getuid():
            return None
        raw = (folder / "stat").read_text()
        end = raw.rindex(")")
        name, fields = raw[raw.index("(") + 1:end], raw[end + 2:].split()
        if fields[0] == "Z" or (names is not None and name not in names):
            return None
        swap = None
        if with_swap:
            swap = re.search(r"^VmSwap:\s+(\d+)", (folder / "status").read_text(), re.M)
        return Proc(int(pid), int(fields[1]), int(fields[2]), int(fields[3]),
                    int(fields[19]), int(fields[11]) + int(fields[12]),
                    int(fields[21]) * os.sysconf("SC_PAGE_SIZE"),
                    int(swap[1]) * 1024 if swap else 0, name, int(fields[4]), int(fields[5]))
    except (OSError, ValueError, IndexError):
        return None


def process_table(*, with_swap=True, names=None):
    table = {}
    with os.scandir("/proc") as entries:
        for entry in entries:
            if entry.name.isdigit() and (proc := read_proc(int(entry.name), with_swap=with_swap, names=names)):
                table[proc.pid] = proc
    return table


def descendants(root, table):
    found, frontier = {}, [root]
    children = {}
    for proc in table.values():
        children.setdefault(proc.ppid, []).append(proc.pid)
    while frontier:
        pid = frontier.pop()
        if pid in found or pid not in table:
            continue
        found[pid] = table[pid]
        frontier.extend(children.get(pid, []))
    return found


def process_scope(info, table, kind):
    """Only the exact foreground process group descended from this pane's shell."""
    shell = table.get(info.get("shell_pid"))
    fg = info.get("foreground_process_group_id")
    if not shell or shell.name not in SHELLS or not fg or fg == shell.pgrp:
        return {}, []
    tree = descendants(shell.pid, table)
    foreground = {p.pid: p for p in tree.values() if p.pgrp == fg and p.pid != shell.pid}
    if not foreground or not any(p.name == kind for p in foreground.values()):
        return {}, []
    roots = sorted(pid for pid, p in foreground.items() if p.ppid not in foreground)
    scope = {}
    for pid in roots:
        scope.update(descendants(pid, table))
    if shell.pid in scope or os.getpid() in scope:
        return {}, []
    return scope, roots


def parse_time(value):
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError, AttributeError):
        return None


def project_records(root, socket_path, *, strict=False):
    # coordinators: pane id -> project slug (membership tests work like a set).
    records, coordinators = {}, {}
    root = Path(root).expanduser()
    for project in root.iterdir() if root.exists() else []:
        if not project.is_dir() or project.name.startswith("."):
            continue
        try:
            binding = read_json(project / ".state/coordinator.json")
            if not isinstance(binding, dict):
                raise ValueError("Invalid project coordinator binding")
            if binding.get("socket") != socket_path:
                continue
            if binding.get("pane_id"):
                coordinators[binding["pane_id"]] = project.name
            for file in (project / "threads").glob("*.toml"):
                try:
                    record = tomllib.loads(file.read_text())
                    if record.get("machine") or not record.get("pane_id"):
                        continue
                    record["project"] = project.name
                    record["record_path"] = str(file)
                    if strict and record["pane_id"] in records:
                        raise GuardError("Conflicting project thread records for pane")
                    records[record["pane_id"]] = record
                except (OSError, ValueError):
                    if strict:
                        raise
        except (OSError, ValueError):
            if strict:
                raise
    return records, coordinators


def identity(pane):
    session = pane.get("agent_session") or {}
    return [pane.get("terminal_id"), pane.get("agent"), session.get("kind"), session.get("value")]


def activity(pane):
    # Pane revisions also change on metadata, resizing, and UI bookkeeping.
    # AgentInfo state sequences and passive terminal contents track actual activity.
    return [pane.get("state_change_seq"), pane.get("agent_status"), pane.get("_screen_digest")]


def resume_args(kind, session):
    if session.get("kind") != "id" or not session.get("value") or session.get("agent") != kind:
        raise GuardError("No matching native session ID; cannot hibernate")
    value = session["value"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", value):
        raise GuardError("Unsafe or unsupported session ID")
    flags = {"claude": "--resume", "codex": "resume", "opencode": "--session"}
    if kind not in flags:
        raise GuardError("Agent does not have a supported resume adapter")
    return [flags[kind], value]


def is_coordinator(pane, coordinators):
    group = (pane.get("tokens") or {}).get("hp_group", "").split("!")
    return pane["pane_id"] in coordinators or (len(group) > 1 and group[1] == "0") or pane.get("name", "").startswith("hpc-")


def protection(pane, record, coordinators, cfg):
    pid = pane["pane_id"]
    tokens = pane.get("tokens") or {}
    project = (record or {}).get("project", tokens.get("hp_project"))
    if pane.get("focused"):
        return "focused"
    if pid in cfg["protected_panes"] or project in cfg["protected_projects"]:
        return "pinned"
    if is_coordinator(pane, coordinators):
        return "coordinator"
    if cfg["managed_threads_only"] and not record:
        return "unmanaged"
    if record and (record.get("prompt_pending") or record.get("brief_claimed") or record.get("error") or record.get("brief_stuck")):
        return "thread requires attention"
    if not pane.get("agent"):
        return "no agent in pane"
    if pane.get("agent_status") not in SAFE_STATES:
        return f"agent is {pane.get('agent_status') or 'in an unknown state'}"
    try:
        resume_args(pane.get("agent"), pane.get("agent_session") or {})
    except GuardError as exc:
        return str(exc)
    return ""


def linux_memory_sample():
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        values[key] = int(value.strip().split()[0]) * 1024
    available = 100 * values["MemAvailable"] / values["MemTotal"]
    psi = 0.0
    with contextlib.suppress(OSError, ValueError):
        sample = re.search(r"^some avg10=([\d.]+)", Path("/proc/pressure/memory").read_text(), re.M)
        if sample:
            psi = float(sample[1])
    return {"available_percent": round(available, 2), "available_mib": round(values["MemAvailable"] / MIB),
            "swap_used_mib": round((values["SwapTotal"] - values["SwapFree"]) / MIB),
            "psi_some_avg10": psi}


def read_oom_counter(server, boot, prior, proc_root=Path("/proc"), cgroup_root=Path("/sys/fs/cgroup")):
    """Watch the cgroup of the authenticated Herdr socket peer, even if the peer exits."""
    live = False
    if server:
        peer_boot, pid, start = server.split(":")
        proc = read_proc(pid, root=proc_root, with_swap=False) if peer_boot == boot else None
        live = proc is not None and proc.start == int(start)
    try:
        if live:
            row = next((line for line in (proc_root / pid / "cgroup").read_text().splitlines()
                        if line.startswith("0::/")), "")
            group = row[3:]
        else:
            group = prior.get("cgroup", "")
        if not group.startswith("/") or ".." in Path(group).parts:
            return None
        with (cgroup_root / group.lstrip("/") / "memory.events").open() as stream:
            stat = os.fstat(stream.fileno())
            identity = [stat.st_dev, stat.st_ino]
            if not live and identity != prior.get("identity"):
                return None
            for line in stream:
                name, value = line.split()
                if name == "oom_kill":
                    return {"cgroup": group, "identity": identity, "count": int(value)}
    except (OSError, ValueError):
        return None
    return None


def parse_oom_victim(message, timestamp, cgroup):
    # Global OOM messages can name another cgroup. Use task_memcg (the
    # victim's group), rather than oom_memcg (where reclaim was attempted).
    match = re.search(r"(?:^|\s)oom-kill:.*?task_memcg=([^,]+),task=(.*?),pid=(\d+)(?:,|$)", message)
    if match:
        group, name, pid = match.groups()
        if group == cgroup or group.startswith(cgroup.rstrip("/") + "/"):
            return {"at": timestamp, "name": name, "pid": int(pid)}
    return None


def oom_victims(cgroup, since, until):
    """Read recent kernel messages with bounded subprocess time and output."""
    journal = ["journalctl", "-k", "-b", "--no-pager", "--output=json", "--lines=128",
               "--grep=oom-kill:", f"--since=@{since:.6f}", f"--until=@{until:.6f}"]
    victims = {}
    with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError):
        output = subprocess.run(journal, capture_output=True, text=True, timeout=1, check=True).stdout
        for line in output.splitlines():
            try:
                entry = json.loads(line)
                stamp = int(entry["_SOURCE_REALTIME_TIMESTAMP"] if "_SOURCE_REALTIME_TIMESTAMP" in entry
                            else entry["__REALTIME_TIMESTAMP"]) / 1_000_000
                victim = parse_oom_victim(entry["MESSAGE"], stamp, cgroup)
                if victim:
                    victims[victim["pid"]] = victim
            except (KeyError, TypeError, ValueError):
                continue
    if not victims:
        # WSL may expose the kernel ring while its journal lacks kernel entries.
        with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError):
            boot_wall = time.time() - float(Path("/proc/uptime").read_text().split()[0])
            with tempfile.TemporaryFile() as output:
                subprocess.run(["dmesg", "--color=never", "--time-format=raw"], stdout=output,
                               stderr=subprocess.DEVNULL, timeout=1, check=True)
                output.seek(0)
                for line in output:
                    match = re.match(rb"^\[\s*(\d+\.\d+)\]\s*(.*)", line)
                    if not match:
                        continue
                    stamp = boot_wall + float(match[1])
                    if since <= stamp <= until:
                        victim = parse_oom_victim(os.fsdecode(match[2]), stamp, cgroup)
                        if victim:
                            victims[victim["pid"]] = victim
    return sorted(victims.values(), key=lambda victim: victim["at"])


def memory_sample(cfg, state):
    memory = linux_memory_sample()
    host = state.get("host_sample", {})
    now = time.time()
    if cfg["sample_windows_host"] and now - host.get("at", 0) >= 120 and "microsoft" in Path("/proc/sys/kernel/osrelease").read_text().lower():
        exe = Path("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
        if exe.exists():
            try:
                command = "$m=Get-CimInstance Win32_OperatingSystem; Write-Output ([string]$m.TotalVisibleMemorySize + ',' + [string]$m.FreePhysicalMemory)"
                out = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", command], capture_output=True, text=True, timeout=8, check=True)
                total, free = map(int, out.stdout.strip().split(","))
                host = {"at": now, "available_percent": free / total * 100}
            except (OSError, ValueError, ZeroDivisionError, subprocess.SubprocessError):
                host = {"at": now, "error": "Windows memory sample unavailable"}
        state["host_sample"] = host
    host_percent = host.get("available_percent") if now - host.get("at", 0) < 300 else None
    return memory | {"host_available_percent": host_percent}


def proc_args(pid, file):
    """Read a bounded prefix of procfs's NUL-delimited argv or environment."""
    with open(f"/proc/{pid}/{file}", "rb") as stream:
        return stream.read(65536).split(b"\0")[:-1]


def pane_binding(pid):
    wanted = {b"HERDR_SOCKET_PATH", b"HERDR_PANE_ID"}
    values = {}
    for item in proc_args(pid, "environ"):
        key, _, value = item.partition(b"=")
        if key in wanted:
            if key in values:
                return None, None
            values[key] = os.fsdecode(value)
    return values.get(b"HERDR_SOCKET_PATH"), values.get(b"HERDR_PANE_ID")


def is_app_server(proc):
    if proc.name != "codex":
        return False
    args = proc_args(proc.pid, "cmdline")
    if not args:
        raise GuardError("Codex command line unavailable")
    return args[1:2] == [b"app-server"]


def runaway_reason(proc, prior, elapsed, cfg):
    if proc.name == "codex" and proc.rss >= cfg["codex_app_server_max_rss_mib"] * MIB and is_app_server(proc):
        return f"Codex app-server RSS {proc.rss / MIB:.0f} MiB reached its {cfg['codex_app_server_max_rss_mib']:g} MiB cap"
    if prior is None or proc.rss < cfg["runaway_min_rss_mib"] * MIB or not 0 < elapsed <= 3 * cfg["runaway_sample_seconds"]:
        return ""
    rate = (proc.rss - prior) / MIB / elapsed
    if rate < cfg["runaway_growth_mib_per_second"]:
        return ""
    return (f"{proc.name} RSS {proc.rss / MIB:.0f} MiB grew {rate:.0f} MiB/s "
            f"(threshold {cfg['runaway_growth_mib_per_second']:g} MiB/s)")


def foreground_worker(proc, binding, record):
    """Verify pane ownership from the live foreground tty and its Herdr shell."""
    if not proc.tty or proc.pgrp != proc.foreground or not record:
        return False
    shell = read_proc(proc.session, with_swap=False)
    if (not shell or shell.pid == proc.pid or shell.name not in SHELLS or shell.tty != proc.tty
            or shell.foreground != proc.pgrp or pane_binding(shell.pid) != binding):
        return False
    parent = read_proc(shell.ppid, with_swap=False)
    if not parent or parent.name != "herdr" or parent.start > shell.start:
        return False
    # The tty session, matching shell environment and exact recorded directory
    # guard against inherited pane tags on detached or unrelated processes.
    cwd = record.get("worktree_path") or record.get("cwd")
    return bool(cwd and os.path.isabs(cwd) and os.readlink(f"/proc/{proc.pid}/cwd") == os.path.realpath(cwd))


def pressure_level(memory, cfg, previous):
    """Genuine memory pressure only, each reason with its numbers and threshold.

    While already under pressure the recovery thresholds apply (hysteresis).
    Idle agents holding memory is not pressure: a machine with headroom keeps them.
    """
    reasons = []
    linux = cfg["recovery_percent" if previous else "available_percent"]
    if memory["available_percent"] < linux:
        mib = memory.get("available_mib")
        amount = f" ({mib} MiB)" if mib is not None else ""
        reasons.append(f"Linux MemAvailable {fmt_percent(memory['available_percent'])}{amount} is below "
                       f"{fmt_percent(linux)}" + (" (recovery threshold)" if previous else ""))
    host = memory.get("host_available_percent")
    host_limit = cfg["host_recovery_percent" if previous else "host_available_percent"]
    if host is not None and host < host_limit:
        reasons.append(f"Windows host available memory {fmt_percent(host)} is below {fmt_percent(host_limit)}"
                       + (" (recovery threshold)" if previous else ""))
    if memory["psi_some_avg10"] >= cfg["psi_some_avg10"]:
        reasons.append(f"Linux memory stall PSI some avg10 {memory['psi_some_avg10']:g} is at or above {cfg['psi_some_avg10']:g}")
    return reasons


def headroom(memory, cfg):
    parts = [f"Linux MemAvailable {fmt_percent(memory['available_percent'])}"
             + (f" ({memory['available_mib']} MiB)" if memory.get("available_mib") is not None else "")
             + f" >= {fmt_percent(cfg['available_percent'])}",
             f"PSI some avg10 {memory['psi_some_avg10']:g} < {cfg['psi_some_avg10']:g}"]
    if memory.get("host_available_percent") is not None:
        parts.append(f"Windows host {fmt_percent(memory['host_available_percent'])} >= {fmt_percent(cfg['host_available_percent'])}")
    return ", ".join(parts)


def projects_bin(cfg):
    name = cfg["herdr_projects_bin"]
    found = shutil.which(name)
    if not found and "/" not in name:
        # systemd user services often lack ~/.local/bin on PATH.
        local = Path.home() / ".local/bin" / name
        if local.is_file() and os.access(local, os.X_OK):
            found = str(local)
    return found


def thread_states(cfg, slugs):
    """Live thread state from `herdr-projects thread list <slug> --json`, keyed by (project, thread id).

    This is the same grouping herdr-projects shows the user (waiting on you,
    ready for review, working, idle...). Failures are returned per project so
    callers fail closed.
    """
    exe = projects_bin(cfg)
    states, errors = {}, {}
    for slug in sorted(slugs):
        if not exe:
            errors[slug] = f"{cfg['herdr_projects_bin']} not found"
            continue
        try:
            out = subprocess.run([exe, "--root", str(Path(cfg["projects_root"]).expanduser()), "thread", "list", slug, "--json"],
                                 capture_output=True, text=True, timeout=3, check=True)
            data = json.loads(out.stdout)
            if not isinstance(data, list):
                raise ValueError("unexpected thread list output")
            for thread in data:
                if isinstance(thread, dict) and thread.get("id"):
                    states[(slug, thread["id"])] = thread
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            errors[slug] = str(exc)[:200]
    return states, errors


def thread_hold(record, live, now, cfg):
    """(rule, reason) when a managed thread's agent must stay, else ("", "")."""
    if live is None:
        return "thread state unavailable", "thread state unavailable from herdr-projects; failing closed"
    group = live.get("group_token")
    if group in WAITING_GROUPS:
        return "waiting on the user", f"waiting on the user: thread is {WAITING_GROUPS[group]}"
    if group == "working":
        return "thread is working", "thread is working"
    if group not in ELIGIBLE_GROUPS:
        return "thread state unavailable", f"unrecognised thread group {group!r}; failing closed"
    thread = record | live
    if thread.get("status") != "resolved":
        if thread.get("report_hash") and thread.get("report_hash") != thread.get("acked_report_hash"):
            return "waiting on the user", "waiting on the user: unacknowledged report"
        if str(thread.get("pr_state", "")).lower() == "open":
            return "waiting on the user", "waiting on the user: open pull request"
        if "waiting" in str(thread.get("activity", "")).lower():
            return "waiting on the user", f"waiting on the user: agent reported {thread['activity']!r}"
    stamps = [parse_time(thread.get(k)) for k in ("last_state_change", "last_report_change", "launched_at", "brief_seen_at")]
    stamps = [s for s in stamps if s]
    if stamps:
        age = now - max(stamps)
        if age < cfg["recent_work_seconds"]:
            return "recently worked", (f"recently worked: last thread activity {fmt_duration(age)} ago "
                                       f"(protected for {fmt_duration(cfg['recent_work_seconds'])})")
    return "", ""


def native_resume_command(kind, args, cwd):
    command = shlex.join([kind, *args])
    return f"cd {shlex.quote(cwd)} && {command}" if cwd else command


def safe_subject(subject):
    cleaned = "".join(c.lower() if c.isascii() and (c.isalnum() or c == "-") else "-" for c in subject)[:40].strip("-")
    return cleaned or "item"


def toml_string(value):
    # JSON string escapes are a subset of TOML basic-string escapes.
    return json.dumps(value, ensure_ascii=True)


def write_inbox(projects_root, slug, subject, event, summary, *, lock_timeout=5,
                item_id=None, created=None, staged=False, mark_staged=None):
    """Leave an item in a herdr-projects inbox, in its own file format (src/inbox.rs).

    The herdr-projects ticker announces unseen items to the coordinator only
    when it is idle and its input box is empty, so this never types into a busy agent.
    """
    project = Path(projects_root).expanduser() / slug
    if not slug or "/" in slug or slug.startswith(".") or not (project / "PROJECT.md").is_file():
        raise GuardError(f"Project {slug!r} not found for coordinator notification")
    inbox = project / "inbox"
    try:
        inbox.mkdir()
    except FileExistsError:
        pass
    else:
        sync_directory(project)
    (project / ".state").mkdir(exist_ok=True)
    with (project / ".state/lock").open("a") as lock:
        deadline = time.monotonic() + lock_timeout
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise GuardError("herdr-projects project lock is busy")
                time.sleep(0.05)
        now = dt.datetime.fromtimestamp(time.time() if created is None else created, dt.timezone.utc)
        if item_id is None:
            item_id = f"{now:%Y%m%dT%H%M%SZ}-memory-guard-{safe_subject(subject)}-mg{time.time_ns() % 10**12}"
        clean = "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in summary)
        front = "".join(f"{key} = {toml_string(value)}\n" for key, value in [
            ("id", item_id), ("kind", "memory-guard"), ("subject", subject),
            ("created", f"{now:%Y-%m-%dT%H:%M:%SZ}"), ("summary", clean), ("event", event)])
        path = inbox / f"{item_id}.md"
        if mark_staged is not None:
            stage = path.with_name(f".{item_id}.pending")
            if not staged:
                # Persist the staging file before recording that it exists. An
                # atomic rename consumes it when publishing, even if the inbox
                # item is handled and eventually pruned before Guard restarts.
                with stage.open("w") as out:
                    out.write(f"+++\n{front}+++\n")
                    os.fchmod(out.fileno(), 0o644)
                    out.flush()
                    os.fsync(out.fileno())
                sync_directory(stage.parent)
                mark_staged()
            try:
                os.replace(stage, path)
            except FileNotFoundError:
                if not staged or stage.exists():
                    raise
            sync_directory(path.parent)
            return item_id
        fd, name = tempfile.mkstemp(prefix=".memory-guard-", dir=path.parent)
        try:
            with os.fdopen(fd, "w") as out:
                out.write(f"+++\n{front}+++\n")
            os.chmod(name, 0o644)
            os.replace(name, path)
        finally:
            if os.path.exists(name):
                os.unlink(name)
    return item_id


class NoticeQueue:
    def __init__(self, directory):
        self.path = directory / "notices.sqlite3"
        self.lock = directory / "notices.lock"

    @contextlib.contextmanager
    def connect(self):
        with contextlib.closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS notices (
                event_key TEXT PRIMARY KEY, item_id TEXT NOT NULL UNIQUE, created REAL NOT NULL,
                cooldown_key TEXT, payload TEXT, next_attempt REAL NOT NULL,
                failures INTEGER NOT NULL DEFAULT 0, staged INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS notice_due ON notices(next_attempt) WHERE payload IS NOT NULL")
            db.execute("CREATE INDEX IF NOT EXISTS notice_cooldown ON notices(cooldown_key, created)")
            yield db

    def enqueue(self, key, root, slug, subject, event, summary, *, cooldown_key=None, cooldown=0):
        key = json.dumps([key, str(Path(root).expanduser().absolute()), slug])
        now = time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT item_id FROM notices WHERE event_key = ?", (key,)).fetchone()
            if existing:
                return existing[0]
            if cooldown_key is not None and db.execute(
                    "SELECT 1 FROM notices WHERE cooldown_key = ? AND created > ? LIMIT 1",
                    (cooldown_key, now - cooldown)).fetchone():
                return None
            timestamp = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            item = f"{timestamp}-memory-guard-{hashlib.sha256(key.encode()).hexdigest()}"
            payload = json.dumps([str(Path(root).expanduser().absolute()), slug, subject, event, summary])
            db.execute("""INSERT INTO notices (event_key, item_id, created, cooldown_key, payload, next_attempt)
                          VALUES (?, ?, ?, ?, ?, ?)""", (key, item, now, cooldown_key, payload, now))
        return item

    def pending(self):
        if not self.path.exists():
            return 0
        with self.connect() as db:
            return db.execute("SELECT count(*) FROM notices WHERE payload IS NOT NULL").fetchone()[0]

    def flush(self):
        if not self.path.exists():
            return
        with self.lock.open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            with self.connect() as db:
                rows = db.execute("""SELECT event_key, item_id, created, payload, failures, staged FROM notices
                                     WHERE payload IS NOT NULL AND next_attempt <= ?
                                     ORDER BY next_attempt LIMIT 32""", (time.time(),)).fetchall()
            for key, item, created, payload, failures, staged in rows:
                self.deliver(key, item, created, json.loads(payload), failures, staged)

    def deliver(self, key, item, created, payload, failures, staged):
        def mark_staged():
            with self.connect() as db:
                db.execute("UPDATE notices SET staged = 1 WHERE event_key = ?", (key,))

        try:
            write_inbox(*payload, lock_timeout=0, item_id=item, created=created, staged=staged, mark_staged=mark_staged)
        except (GuardError, OSError) as exc:
            with self.connect() as db:
                delay = min(300, 5 * 2 ** min(failures, 6))
                db.execute("UPDATE notices SET failures = ?, next_attempt = ?, last_error = ? WHERE event_key = ?",
                           (failures + 1, time.time() + delay, str(exc)[:300], key))
        else:
            with self.connect() as db:
                db.execute("UPDATE notices SET payload = NULL, last_error = NULL WHERE event_key = ?", (key,))

    def delivered(self, item):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM notices WHERE item_id = ? AND payload IS NULL", (item,)).fetchone() is not None


def checkpoint_key(data):
    pane = data.get("pane") or {}
    session = pane.get("agent_session") or {}
    return (pane.get("pane_id"), pane.get("terminal_id"), session.get("value"), (data.get("decision") or {}).get("action"))


def checkpoint_succeeded(data):
    outcome = data.get("outcome") or {}
    return outcome.get("status") in {"hibernated", "partial", "closed"} or (
        outcome.get("action") in {"hibernate", "close-resolved-shell"} and "error" not in outcome and outcome.get("status") != "aborted")


def prune_checkpoints(directory, apply=False):
    """Remove superseded duplicate checkpoints of attempts that changed nothing.

    For each (pane, terminal, session, action) only the newest unsuccessful
    attempt is kept, and none once a later attempt succeeded. Successful
    hibernations and unreadable files are always kept.
    """
    groups = {}
    for path in sorted(Path(directory).glob("*.json"), key=lambda p: (int(p.name.split("-")[0]) if p.name.split("-")[0].isdigit() else 0, p.name)):
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            groups.setdefault(checkpoint_key(data), []).append((path, checkpoint_succeeded(data)))
    remove = []
    for items in groups.values():
        last_success = max((i for i, (_, success) in enumerate(items) if success), default=-1)
        failed = [i for i, (_, success) in enumerate(items) if not success]
        for i in failed:
            if i != failed[-1] or i < last_success:
                remove.append(items[i][0])
    if apply:
        for path in remove:
            path.unlink(missing_ok=True)
    return {"remove": [str(p) for p in remove], "applied": apply}


DECISION_ORDER = {"hibernated": 0, "closed": 0, "failed": 0, "ready": 1, "watching": 2, "backoff": 3, "protected": 4}


def render(report):
    """Human-readable dry-run output: one line per pane with its decision and reason."""
    m = report["memory"]
    host = "n/a" if m.get("host_available_percent") is None else fmt_percent(m["host_available_percent"])
    lines = [f"Memory: Linux MemAvailable {fmt_percent(m['available_percent'])} ({m.get('available_mib', '?')} MiB), "
             f"PSI some avg10 {m['psi_some_avg10']:g}, Windows host {host}, swap used {m.get('swap_used_mib', '?')} MiB",
             "Pressure: " + ("; ".join(report["pressure"]) if report["pressure"] else f"none ({report['headroom']})"),
             "Mode: " + ("apply" if report["apply"] and report["enabled"] else "dry run (no signals, no pane changes)")]
    if report.get("ignored_settings"):
        lines.append("Ignored settings: " + ", ".join(report["ignored_settings"]))
    if report.get("thread_state_errors"):
        lines.append("Thread state errors: " + "; ".join(f"{k}: {v}" for k, v in report["thread_state_errors"].items()))
    if report.get("error"):
        lines.append(f"Herdr observation unavailable: {report['error']}")
    for event in report.get("runaways", {}).get("events", {}).values():
        lines.append(f"RUNAWAY PID {event['pid']}: {event['reason']}. {event.get('outcome', 'Observed')}")
    lines.append(f"{len(report['decisions'])} panes ({report['agents']} agents); "
                 f"protected by rule: " + ", ".join(f"{k} {v}" for k, v in sorted(report["protected"].items(), key=lambda kv: -kv[1])))
    lines.append("")
    lines.append(f"{'PANE':<10} {'DECISION':<10} {'THREAD':<32} {'AGENT':<16} REASON")
    for d in sorted(report["decisions"], key=lambda d: (DECISION_ORDER.get(d["decision"], 9), d.get("project") or "", d["pane_id"])):
        who = "/".join(x for x in (d.get("project"), d.get("thread")) if x) or "-"
        agent = f"{d['agent']}({d.get('agent_status') or '?'})" if d.get("agent") else "-"
        lines.append(f"{d['pane_id']:<10} {d['decision']:<10} {who:<32} {agent:<16} {d['reason']}")
    for a in report["actions"]:
        lines.append(f"ACTION {a['pane_id']} {a.get('action')}: " + (f"FAILED {a['error']}" if "error" in a else a.get("status", "done")))
    for pid, h in sorted((report.get("hibernated") or {}).items()):
        lines.append(f"HIBERNATED {pid} {h.get('project')}/{h.get('thread')}: resume with {h.get('resume_command')}")
    return "\n".join(lines)


def plugin_enabled(api):
    plugins = api.call("plugin.list").get("plugins", [])
    return any(p.get("plugin_id") == PLUGIN and p.get("enabled") is True for p in plugins)


class Guard:
    def __init__(self, api, config_dir, state_dir):
        self.api = api
        self.config_dir, self.state_dir = Path(config_dir), Path(state_dir)
        self.config_path = self.config_dir / "config.json"
        self.key = hashlib.sha256(api.path.encode()).hexdigest()[:12]
        self.directory = self.state_dir / self.key
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.state_path = self.directory / "state.json"
        self.status_path = self.directory / "status.json"
        self.runaway_path = self.directory / "runaway.json"
        self.idle_path = self.directory / "idle-candidates.json"
        self.notices = NoticeQueue(self.directory)
        self.server = read_json(self.state_path).get("server")
        self.available_samples = deque()
        self.rss_samples = {}
        self.rss_sampled_at = 0

    @contextlib.contextmanager
    def locked(self):
        with (self.directory / "cycle.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def cycle(self, apply=False):
        with self.locked():
            return self._cycle(apply)

    def publish_status(self, report=None):
        with (self.directory / "status.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            latest = read_json(self.status_path) if report is None else report
            pending = self.notices.pending()
            if report is not None or latest.get("notices_pending") != pending:
                latest["notices_pending"] = pending
                atomic_json(self.status_path, latest)
        return pending

    def runaway_cycle(self, apply=False, authorized=None):
        # Independent of the Herdr cycle lock, even during socket timeouts or checkpointing.
        with (self.directory / "runaway.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return self._runaway_cycle(apply, authorized)

    def _runaway_cycle(self, apply, authorized):
        cfg = config_load(self.config_path)
        memory = linux_memory_sample()
        table = process_table(with_swap=False, names=AGENTS)
        now = time.monotonic()
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        previous = read_json(self.runaway_path)
        if previous.get("boot") != boot:
            previous = {}
        events = previous.get("events", {})
        report = {"at": time.time(), "boot": boot, "memory": memory,
                  "pressure": pressure_level(memory, cfg, bool(previous.get("pressure"))), "events": {}}
        active = apply and cfg["enabled"] and (authorized is None or authorized.is_set())
        self.warn_early(cfg, report, previous, table, now, active)
        records, coordinators = None, None
        for proc in table.values():
            key = f"{proc.pid}:{proc.start}"
            event = events.get(key)
            if event:
                report["events"][key] = event
            try:
                reason = runaway_reason(proc, self.rss_samples.get(key), now - self.rss_sampled_at, cfg)
                if not reason and not event:
                    continue
                shared = is_app_server(proc)
                try:
                    binding = pane_binding(proc.pid)
                except OSError:
                    if not shared:
                        continue
                    binding = (None, None)
                socket_path, pane_id = binding
                if socket_path != self.api.path and not (shared and socket_path is None):
                    continue
                if records is None:
                    records, coordinators = project_records(cfg["projects_root"], self.api.path)
                record = records.get(pane_id)
                if event is None:
                    event = {"pid": proc.pid, "at": time.time(), "reason": reason, "pane_id": None if shared else pane_id,
                             "project": (record or {}).get("project") if not shared else None, "notified": []}
                    report["events"][key] = event
                if not active:
                    continue
                if shared:
                    event["outcome"] = "Shared app-server; alert only"
                    targets = {slug: "memory-guard" for slug in coordinators.values()}
                elif record:
                    targets = {record["project"]: record.get("id") or "memory-guard"}
                    if reason and cfg["terminate_runaway"] and not event.get("signaled"):
                        self.notify_runaway(cfg, event, targets, boot, key)
                        self.notices.flush()
                        try:
                            self.signal_runaway(proc, binding, record, authorized)
                        except (GuardError, OSError, ValueError) as exc:
                            event["outcome"] = f"SIGTERM withheld: {str(exc)[:160]}"
                        else:
                            event.update(signaled=True, outcome="SIGTERM sent", notified=[], notice_ids={})
                            self.audit(event | {"action": "runaway-sigterm"}, filename="runaway-audit.jsonl")
                else:
                    project = coordinators.get(pane_id)
                    targets = {project: "memory-guard"} if project else {}
                    event.update(project=project, outcome="No managed worker binding; no signal sent")
                self.notify_runaway(cfg, event, targets, boot, key)
            except (GuardError, OSError, ValueError):
                # A process can exit between any two procfs reads.
                continue
        self.rss_samples = {f"{p.pid}:{p.start}": p.rss for p in table.values()}
        self.rss_sampled_at = now
        self.watch_oom(cfg, report, previous, apply)
        if apply:
            self.notices.flush()
            for event in report["events"].values():
                for slug, item in event.get("notice_ids", {}).items():
                    if slug not in event["notified"] and self.notices.delivered(item):
                        event["notified"].append(slug)
            report["notices_pending"] = self.publish_status()
        else:
            report["notices_pending"] = self.notices.pending()
        atomic_json(self.runaway_path, report)
        return report

    def notify_runaway(self, cfg, event, targets, boot, process_key):
        if not cfg["notify_coordinators"]:
            return
        notice_ids = event.setdefault("notice_ids", {})
        for slug, subject in targets.items():
            if slug in notice_ids or slug in event["notified"]:
                continue
            summary = (f"Memory Guard detected PID {event['pid']}: {event['reason']}. "
                       f"{event.get('outcome', 'Observed; no signal sent')}.")
            key = ["runaway", boot, process_key, bool(event.get("signaled"))]
            notice_ids[slug] = self.notices.enqueue(key, cfg["projects_root"], slug, subject, "runaway memory process", summary)

    def warn_early(self, cfg, report, previous, table, now, active):
        available = report["memory"]["available_percent"]
        warning_at = cfg["early_warning_available_percent"]
        samples = self.available_samples
        window = max(30, cfg["runaway_sample_seconds"] * 3)
        while samples and samples[0][0] < now - window:
            samples.popleft()
        falling = bool(samples and max(sample[1] for sample in samples) - available >= 0.5)
        samples.append((now, available))
        episode = previous.get("early_episode")
        if available >= max(warning_at, cfg["recovery_percent"]):
            episode = None
        in_warning_band = (cfg["available_percent"] <= available < warning_at and falling and not report["pressure"])
        if in_warning_band and episode is None:
            episode = time.time_ns()
        report.update(early_episode=episode, early_warning=in_warning_band)
        if not in_warning_band or not active or not cfg["notify_coordinators"]:
            return
        idle = read_json(self.idle_path)
        age = report["at"] - idle.get("at", 0)
        if not 0 <= age <= cfg["interval_seconds"] * 2:
            return
        for candidate in idle.get("candidates", []):
            pid, start = candidate["process"]
            proc = table.get(pid)
            if (not proc or proc.start != start or candidate["pane_id"] in cfg["protected_panes"]
                    or candidate["project"] in cfg["protected_projects"]
                    or candidate["idle_seconds"] < cfg["pressure_idle_seconds"]
                    or candidate["quiet_seconds"] < cfg["quiet_seconds"]
                    or proc.rss / MIB < cfg["min_reclaim_mib"]):
                continue
            try:
                if pane_binding(proc.pid) != (self.api.path, candidate["pane_id"]) or is_app_server(proc):
                    continue
            except (GuardError, OSError):
                continue
            process_key = [report["boot"], pid, start]
            summary = (f"{candidate['thread']} ({proc.name} in pane {candidate['pane_id']}) has been idle for "
                       f"{fmt_duration(candidate['idle_seconds'])}. Linux MemAvailable is {fmt_percent(available)} "
                       f"and falling, below the {fmt_percent(warning_at)} warning threshold. "
                       "Memory Guard may hibernate idle workers if memory pressure develops. "
                       "This warning did not signal or hibernate the worker.")
            self.notices.enqueue(["early", episode, process_key], cfg["projects_root"], candidate["project"],
                                 candidate["thread"], "early memory pressure warning", summary,
                                 cooldown_key=json.dumps(process_key), cooldown=cfg["early_warning_cooldown_seconds"])

    def watch_oom(self, cfg, report, previous, apply):
        prior = previous.get("oom", {})
        sampled_at = time.time()
        sample = read_oom_counter(self.server, report["boot"], prior)
        report["oom"] = prior
        if sample is None:
            return
        report["oom_kill"] = sample["count"]
        if not apply:
            return
        now = time.time()
        same = sample["identity"] == prior.get("identity") and sample["count"] >= prior["count"]
        sample.update(sampled_at=sampled_at, generation=prior["generation"] if same else time.time_ns())
        if same and sample["count"] > prior["count"]:
            victims = oom_victims(sample["cgroup"], prior["sampled_at"], now)
            first = prior["count"] + 1
            known = len(victims) == sample["count"] - prior["count"]
            for count in range(first, sample["count"] + 1):
                key = f"{report['boot']}-{sample['generation']}-{count}"
                audit_path = self.directory / "oom-events" / f"{key}.json"
                incident = read_json(audit_path)
                if not incident:
                    victim = victims[count - first] if known else None
                    incident = {"action": "oom-kill", "detected_at": now, "oom_kill": count,
                                "cgroup": sample["cgroup"], "victim": victim}
                    atomic_json(audit_path, incident)
                if cfg["notify_coordinators"]:
                    victim = incident["victim"]
                    stamp = dt.datetime.fromtimestamp(victim["at"] if victim else incident["detected_at"], dt.timezone.utc)
                    when = stamp.strftime("%Y-%m-%d %H:%M:%S UTC")
                    detail = f"{victim['name']} (PID {victim['pid']}) was killed at {when}." if victim else (
                        f"Detected at {when}; the kernel log did not identify a matching victim.")
                    self.notices.enqueue(["oom", key], cfg["projects_root"], "herdr-dash", "memory-guard",
                                         "Herdr cgroup OOM kill",
                                         f"Herdr server cgroup oom_kill reached {count}. {detail}")
        report["oom"] = sample

    def signal_runaway(self, proc, binding, expected_record, authorized):
        if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            raise GuardError("Linux pidfd support is required")
        fd = os.pidfd_open(proc.pid)
        try:
            cfg = config_load(self.config_path)
            if not cfg["enabled"] or not cfg["terminate_runaway"] or (authorized is not None and not authorized.is_set()):
                raise GuardError("Runaway signaling is disabled")
            socket_path, pane_id = binding
            if socket_path != self.api.path or not pane_id or pane_id in cfg["protected_panes"]:
                raise GuardError("Pane is protected or belongs to another Herdr session")
            records, coordinators = project_records(cfg["projects_root"], self.api.path, strict=True)
            record = records.get(pane_id)
            if (not record or record != expected_record or not record.get("id") or pane_id in coordinators
                    or record["project"] in cfg["protected_projects"]):
                raise GuardError("Pane is protected or the managed thread binding changed")
            current = read_proc(proc.pid, with_swap=False)
            if (not current or (current.start, current.name) != (proc.start, proc.name)
                    or current.rss < cfg["runaway_min_rss_mib"] * MIB or is_app_server(current)
                    or pane_binding(current.pid) != binding or not foreground_worker(current, binding, record)):
                raise GuardError("Process is no longer a verified runaway foreground worker")
            tree = descendants(current.pid, process_table(with_swap=False))
            if any(is_app_server(child) for child in tree.values() if child.pid != current.pid):
                raise GuardError("Worker hosts a shared Codex app-server")
            latest = config_load(self.config_path)
            if (latest != cfg or (authorized is not None and not authorized.is_set())):
                raise GuardError("Runaway signaling policy changed")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
        finally:
            os.close(fd)

    def observe_pane(self, pane, agent=None):
        pane = dict(pane)
        if pane.get("agent"):
            if agent is None:
                agent = self.api.call("agent.get", target=pane["pane_id"])["agent"]
            if identity(agent) != identity(pane):
                raise GuardError("Agent changed while observing pane")
            if agent.get("agent_status") != pane.get("agent_status"):
                raise GuardError("Pane became active or status changed while observing")
            focused = bool(pane.get("focused") or agent.get("focused"))
            pane.update(agent)
            pane["focused"] = focused
        read = self.api.call("pane.read", pane_id=pane["pane_id"], source="detection", lines=80, strip_ansi=True)["read"]
        if not isinstance(read.get("text"), str):
            raise GuardError("Passive terminal content unavailable")
        pane["_screen_digest"] = hashlib.sha256(read["text"].encode()).hexdigest()
        return pane

    def _cycle(self, apply):
        cfg = config_load(self.config_path)
        self.api.timeout = cfg["herdr_timeout_seconds"]
        now = time.time()
        server = self.api.server_identity()
        self.server = server
        state = read_json(self.state_path)
        if state.get("server") != server or state.get("observation_version") != 3:
            state = {"server": server, "observation_version": 3, "observations": {}, "failures": {}}
        state.setdefault("failures", {})
        snapshot = self.api.call("session.snapshot")["snapshot"]
        agents = {a["pane_id"]: a for a in snapshot.get("agents", [])}
        table = process_table()
        table_sampled_at = time.monotonic()
        records, coordinators = project_records(cfg["projects_root"], self.api.path)
        memory = memory_sample(cfg, state)
        pressure = pressure_level(memory, cfg, state.get("pressure", False))
        decisions, protected = {}, Counter()

        def note(pane, record, decision, reason, rule=None):
            tokens = pane.get("tokens") or {}
            project = (record or {}).get("project") or tokens.get("hp_project")
            if not project and isinstance(coordinators, dict):
                project = coordinators.get(pane["pane_id"])
            decisions[pane["pane_id"]] = {
                "pane_id": pane["pane_id"], "project": project,
                "thread": (record or {}).get("id"), "agent": pane.get("agent"), "agent_status": pane.get("agent_status"),
                "decision": decision, "reason": reason}
            if decision == "protected":
                protected[rule or reason] += 1

        admitted = []
        for pane in snapshot["panes"]:
            pid = pane["pane_id"]
            # Global focus is authoritative even if a PaneInfo omitted its flag.
            if pid == snapshot.get("focused_pane_id"):
                pane = pane | {"focused": True}
            record = records.get(pid)
            reason = protection(pane, record, coordinators, cfg)
            shell_candidate = bool(cfg["close_resolved_shells"] and record and record.get("status") == "resolved"
                                   and not pane.get("agent") and not pane.get("focused") and pid not in cfg["protected_panes"]
                                   and record["project"] not in cfg["protected_projects"] and not is_coordinator(pane, coordinators))
            if reason and not shell_candidate:
                note(pane, record, "protected", reason)
                continue
            admitted.append((pane, record, shell_candidate))
        slugs = {record["project"] for _, record, shell in admitted if record and not shell}
        threads, thread_errors = thread_states(cfg, slugs) if slugs else ({}, {})

        observations, candidates, scopes, signatures = {}, [], {}, {}
        socket_stalled = False
        for pane, record, shell_candidate in admitted:
            pid = pane["pane_id"]
            live = threads.get((record["project"], record.get("id"))) if record else None
            if record and not shell_candidate:
                rule, hold = thread_hold(record, live, now, cfg)
                if hold:
                    note(pane, record, "protected", hold, rule)
                    continue
            signatures[pid] = failure_signature(pane, record, live)
            failure = state["failures"].get(pid)
            if failure and failure.get("signature") != signatures[pid]:
                state["failures"].pop(pid)
                failure = None
            if failure and (failure.get("permanent") or now < failure["next_at"]):
                wait = ("not retrying until the pane or thread changes" if failure.get("permanent")
                        else f"next attempt in {fmt_duration(failure['next_at'] - now)}")
                note(pane, record, "backoff", f"{failure['count']} failed attempt(s), last: {failure['error']}; {wait}", "backoff")
                continue
            if socket_stalled:
                note(pane, record, "protected", "Herdr socket timed out earlier this cycle")
                continue
            try:
                info = self.api.call("pane.process_info", pane_id=pid)["process_info"]
                pane = self.observe_pane(pane, agents.get(pid))
            except (GuardError, OSError) as exc:
                socket_stalled = isinstance(exc, TimeoutError)
                if getattr(exc, "code", None) == "pane_not_found":
                    delay = backoff(state["failures"], pid, signatures[pid], now, cfg, exc, "observation")
                    note(pane, record, "backoff", f"Pane not found; next attempt in {fmt_duration(delay)}")
                    continue
                note(pane, record, "protected", f"process info unavailable: {str(exc)[:120]}", "process info unavailable")
                continue
            if failure and failure.get("phase") == "observation":
                state["failures"].pop(pid)
            if shell_candidate:
                shell = table.get(info.get("shell_pid"))
                tree = descendants(shell.pid, table) if shell else {}
                if not shell or shell.name not in SHELLS or info.get("foreground_process_group_id") != shell.pgrp or len(tree) != 1:
                    note(pane, record, "protected", "resolved pane has running processes")
                    continue
                scope, roots, action = tree, [shell.pid], "close-resolved-shell"
            else:
                scope, roots = process_scope(info, table, pane.get("agent"))
                action = "hibernate"
                if not scope:
                    note(pane, record, "protected", "unverified foreground agent")
                    continue
            fingerprint = [identity(pane), [[p.pid, p.start] for p in sorted(scope.values(), key=lambda p: p.pid)]]
            ticks = sum(p.ticks for p in scope.values())
            prior = state.get("observations", {}).get(pid, {})
            same = prior.get("fingerprint") == fingerprint
            # A long monitoring gap invalidates all quiet evidence.
            gap = now - prior.get("at", now)
            continuous = same and 0 < gap <= max(90, cfg["interval_seconds"] * 3)
            cpu = max(0, ticks - prior.get("ticks", ticks)) / os.sysconf("SC_CLK_TCK") / max(gap, 0.01) * 100
            quiet = continuous and prior.get("activity") == activity(pane) and cpu <= cfg["max_cpu_percent"]
            seed = now
            if record and (record.get("last_state") == pane.get("agent_status") or shell_candidate):
                seed = min(now, max(parse_time(record.get("last_state_change")) or now,
                                    parse_time(record.get("updated")) or now))
            observation = {"fingerprint": fingerprint, "activity": activity(pane), "ticks": ticks, "at": now,
                           "cpu_sampled_at": table_sampled_at,
                           "quiet_since": prior["quiet_since"] if quiet else now,
                           "idle_since": prior["idle_since"] if continuous else seed,
                           "samples": prior.get("samples", 0) + 1 if quiet else 1}
            if continuous and (not quiet or pane.get("focused")):
                observation["idle_since"] = now
            observations[pid] = observation
            rss, swap = sum(p.rss for p in scope.values()), sum(p.swap for p in scope.values())
            candidate = {"pane_id": pid, "action": action, "agent": pane.get("agent"),
                         "project": (record or {}).get("project"), "thread": (record or {}).get("id"),
                         "rss_mib": round(rss / MIB, 1), "swap_mib": round(swap / MIB, 1),
                         "idle_seconds": int(now - observation["idle_since"]),
                         "quiet_seconds": int(now - observation["quiet_since"]), "ready": False, "reason": ""}
            candidates.append(candidate)
            scopes[pid] = (pane, record, scope, roots, info, observation)

        pressure_text = "; ".join(pressure)
        for c in candidates:
            size, idle, quiet = c["rss_mib"] + c["swap_mib"], c["idle_seconds"], c["quiet_seconds"]
            ready = False
            if c["action"] == "close-resolved-shell":
                need = cfg["resolved_shell_seconds"]
                if idle < need:
                    why = f"empty shell of a resolved thread, idle {fmt_duration(idle)} of {fmt_duration(need)} before closing"
                elif quiet < cfg["quiet_seconds"]:
                    why = f"empty shell of a resolved thread, quiet {fmt_duration(quiet)} of {fmt_duration(cfg['quiet_seconds'])}"
                else:
                    ready, why = True, (f"thread resolved and its empty shell pane idle {fmt_duration(idle)} "
                                        f"(>= {fmt_duration(need)}); closes the pane, keeps the worktree")
            elif not pressure:
                why = f"no memory pressure: {headroom(memory, cfg)}"
            elif idle < cfg["pressure_idle_seconds"]:
                why = f"memory pressure ({pressure_text}) but agent idle only {fmt_duration(idle)} of {fmt_duration(cfg['pressure_idle_seconds'])}"
            elif quiet < cfg["quiet_seconds"]:
                why = f"memory pressure ({pressure_text}) but quiet only {fmt_duration(quiet)} of {fmt_duration(cfg['quiet_seconds'])}"
            elif size < cfg["min_reclaim_mib"]:
                why = f"memory pressure ({pressure_text}) but would free only {size:.0f} MiB (< {cfg['min_reclaim_mib']} MiB)"
            else:
                ready, why = True, (f"memory pressure: {pressure_text}; agent idle {fmt_duration(idle)}, "
                                    f"quiet {fmt_duration(quiet)}; frees ~{size:.0f} MiB")
            c["ready"], c["reason"] = ready, why
            pane, record = scopes[c["pane_id"]][:2]
            note(pane, record, "ready" if ready else "watching", why)
        candidates.sort(key=lambda c: (c["ready"], c["action"] == "hibernate", c["rss_mib"] + c["swap_mib"], c["idle_seconds"]), reverse=True)
        present = {p["pane_id"] for p in snapshot["panes"]}
        state.update(observations=observations, pressure=bool(pressure),
                     failures={k: v for k, v in state["failures"].items() if k in present})
        atomic_json(self.state_path, state)
        hibernated = self.refresh_registry(snapshot)
        report = {"at": now, "enabled": cfg["enabled"], "apply": apply, "server": server,
                  "panes": len(snapshot["panes"]), "agents": len(snapshot.get("agents", [])),
                  "memory": memory, "pressure": pressure, "headroom": headroom(memory, cfg),
                  "eligible_idle_mib": round(sum(c["rss_mib"] + c["swap_mib"] for c in candidates if c["action"] == "hibernate")),
                  "protected": dict(protected), "thread_state_errors": thread_errors,
                  "ignored_settings": ignored_settings(self.config_path),
                  "candidates": candidates, "actions": [], "hibernated": hibernated, "decisions": []}
        if apply:
            idle_candidates = []
            if not pressure and not socket_stalled:
                for candidate in candidates:
                    if candidate["action"] != "hibernate" or not candidate["project"] or not candidate["thread"]:
                        continue
                    scope = scopes[candidate["pane_id"]][2]
                    agent = min((proc for proc in scope.values() if proc.name == candidate["agent"]),
                                key=lambda proc: (proc.start, proc.pid))
                    idle_candidates.append({key: candidate[key] for key in (
                        "pane_id", "project", "thread", "idle_seconds", "quiet_seconds")} |
                                           {"process": [agent.pid, agent.start]})
            atomic_json(self.idle_path, {"at": now, "candidates": idle_candidates})
        if apply and cfg["enabled"] and not socket_stalled:
            for c in [c for c in candidates if c["ready"]][:cfg["max_actions_per_cycle"]]:
                pid = c["pane_id"]
                try:
                    result = self.reclaim(c, scopes[pid], cfg, coordinators, server)
                    state["failures"].pop(pid, None)
                    self.after_action(result, c, scopes[pid], cfg)
                    decisions[pid].update(decision="closed" if c["action"] == "close-resolved-shell" else "hibernated")
                except (GuardError, OSError, ValueError) as exc:
                    socket_stalled = isinstance(exc, TimeoutError)
                    permanent = getattr(exc, "permanent", False)
                    delay = backoff(state["failures"], pid, signatures[pid], now, cfg, exc, "action")
                    result = {"pane_id": pid, "action": c["action"], "project": c["project"], "thread": c["thread"],
                              "reason": c["reason"], "error": str(exc),
                              "retry": "not until the pane or thread changes" if permanent else f"in {fmt_duration(delay)}"}
                    decisions[pid].update(decision="failed")
                self.audit(result)
                report["actions"].append(result)
                # Treat ambiguous partial actions as consumed; reobserve before any retry.
                state["observations"].pop(pid, None)
                if socket_stalled:
                    break
            report["hibernated"] = self.registry()
        report["decisions"] = list(decisions.values())
        atomic_json(self.state_path, state)
        self.publish_status(report)
        return report

    # --- hibernated registry (read by coordinators' tools and dashboards) -------

    @property
    def registry_path(self):
        return self.directory / "hibernated.json"

    def registry(self):
        return read_json(self.registry_path).get("hibernated", {})

    def save_registry(self, entries):
        atomic_json(self.registry_path, {"updated": time.time(), "socket": self.api.path, "hibernated": entries})

    def refresh_registry(self, snapshot):
        entries = self.registry()
        panes = {p["pane_id"]: p for p in snapshot["panes"]}
        changed = False
        for pid, entry in list(entries.items()):
            pane = panes.get(pid)
            if pane and pane.get("agent"):
                # Someone resumed it (or reused the pane) outside `guard.py resume`.
                entries.pop(pid)
                self.audit({"action": "resumed-elsewhere", "pane_id": pid, "thread": entry.get("thread")})
                changed = True
            elif entry.get("pane_present") != bool(pane):
                entry["pane_present"] = bool(pane)
                changed = True
        if changed:
            self.save_registry(entries)
        return entries

    def resume_command(self, pane_id):
        return shlex.join(["python3", str(Path(__file__).resolve()), "resume", "--pane", pane_id, "--socket", self.api.path,
                           "--config-dir", str(self.config_dir), "--state-dir", str(self.state_dir)])

    def notify(self, cfg, record, event, summary, key):
        if not cfg["notify_coordinators"] or not record or not record.get("project"):
            return None
        item = self.notices.enqueue(key, cfg["projects_root"], record["project"], record.get("id") or "memory-guard", event, summary)
        self.notices.flush()
        self.publish_status()
        return item if self.notices.delivered(item) else None

    def after_action(self, result, candidate, evidence, cfg):
        pane, record = evidence[0], evidence[1]
        pid = pane["pane_id"]
        thread = (record or {}).get("id") or "unmanaged agent"
        result.update(project=(record or {}).get("project"), thread=(record or {}).get("id"), reason=candidate["reason"])
        if candidate["action"] == "hibernate":
            args = resume_args(pane["agent"], pane["agent_session"])
            cwd = pane.get("foreground_cwd") or pane.get("cwd") or (record or {}).get("cwd") or ""
            entry = {"pane_id": pid, "project": result["project"], "thread": result["thread"], "agent": pane["agent"],
                     "session_id": pane["agent_session"]["value"], "cwd": cwd, "status": result.get("status"),
                     "reason": candidate["reason"], "checkpoint": result["checkpoint"], "hibernated_at": time.time(),
                     "resume_command": self.resume_command(pid),
                     "native_resume_command": native_resume_command(pane["agent"], args, cwd), "pane_present": True}
            entries = self.registry()
            entries[pid] = entry
            self.save_registry(entries)
            event = "hibernated by Memory Guard"
            summary = (f"{thread} ({pane['agent']} in pane {pid}) was hibernated by Memory Guard "
                       f"({result.get('status')}). Reason: {candidate['reason']}. Checkpoint: {result['checkpoint']}. "
                       f"Resume: {entry['resume_command']} . If the pane is gone: {entry['native_resume_command']}")
        else:
            event = "pane closed by Memory Guard"
            summary = (f"{thread}: its empty shell pane {pid} was closed by Memory Guard. Reason: {candidate['reason']}. "
                       f"Checkpoint with recent scrollback: {result['checkpoint']}")
        try:
            result["notified"] = self.notify(cfg, record, event, summary, [event, result["checkpoint"]])
        except (GuardError, OSError, sqlite3.Error) as exc:
            result["notify_error"] = str(exc)

    def reclaim(self, candidate, evidence, cfg, coordinators, server):
        pane, record, scope, roots, info, observation = evidence
        pid = pane["pane_id"]
        if self.api.server_identity() != server:
            raise GuardError("Herdr restarted during observation")
        # Config is reread at the mutation boundary so pause/protect takes effect immediately.
        latest_cfg = config_load(self.config_path)
        if not latest_cfg["enabled"]:
            raise GuardError("Automatic reclamation is paused")
        records, latest_coordinators = project_records(cfg["projects_root"], self.api.path)
        if records.get(pid) != record:
            raise GuardError("Project record changed")
        current = self.observe_pane(self.api.call("pane.get", pane_id=pid)["pane"])
        if identity(current) != identity(pane) or activity(current) != activity(pane):
            raise GuardError("Pane became active or its occupant changed")
        if (current.get("focused") or pid in latest_cfg["protected_panes"] or is_coordinator(current, latest_coordinators)
                or (record or {}).get("project") in latest_cfg["protected_projects"]):
            raise GuardError("Pane is now focused or protected")
        if candidate["action"] == "hibernate":
            reason = protection(current, record, latest_coordinators, latest_cfg)
            if reason:
                raise GuardError(reason)
            if record:
                # The coordinator or user may have just prompted or reviewed the thread.
                live = thread_states(latest_cfg, {record["project"]})[0].get((record["project"], record.get("id")))
                hold = thread_hold(record, live, time.time(), latest_cfg)[1]
                if hold:
                    raise GuardError(hold)
        elif not record or record.get("status") != "resolved":
            raise GuardError("Thread is no longer resolved")
        latest_info = self.api.call("pane.process_info", pane_id=pid)["process_info"]
        if (latest_info.get("shell_pid"), latest_info.get("foreground_process_group_id")) != (info.get("shell_pid"), info.get("foreground_process_group_id")):
            raise GuardError("Foreground process changed")
        fresh_table = process_table()
        if candidate["action"] == "hibernate":
            fresh_scope, fresh_roots = process_scope(latest_info, fresh_table, pane["agent"])
        else:
            fresh_scope = descendants(info["shell_pid"], fresh_table)
            fresh_roots = [info["shell_pid"]]
        if fresh_roots != roots or {(p.pid, p.start) for p in fresh_scope.values()} != {(p.pid, p.start) for p in scope.values()}:
            raise GuardError("Process tree changed")
        elapsed = max(0.01, time.monotonic() - observation["cpu_sampled_at"])
        delta_ticks = sum(max(0, fresh_scope[p.pid].ticks - p.ticks) for p in scope.values())
        # One scheduler tick of quantization slack, then the SAME quiet CPU
        # ceiling as observation. Normal idle CLI housekeeping is not zero CPU.
        allowed_ticks = 1 + elapsed * os.sysconf("SC_CLK_TCK") * latest_cfg["max_cpu_percent"] / 100
        if delta_ticks > allowed_ticks:
            raise GuardError("Processes became CPU-active during final validation")
        checkpoint = self.checkpoint(candidate, pane, record, scope, server, cfg)
        try:
            # Check again after checkpoint I/O and reading terminal output.
            current = self.observe_pane(self.api.call("pane.get", pane_id=pid)["pane"])
            if current.get("focused") or identity(current) != identity(pane) or activity(current) != activity(pane):
                raise GuardError("Pane changed while checkpointing")
            if candidate["action"] == "close-resolved-shell":
                latest = config_load(self.config_path)
                records, coordinators = project_records(latest["projects_root"], self.api.path)
                if (not latest["enabled"] or records.get(pid) != record or is_coordinator(current, coordinators)
                        or pid in latest["protected_panes"] or record["project"] in latest["protected_projects"]):
                    raise GuardError("Resolved pane became protected before closing")
                # Never close a shell with even one background descendant.
                if len(descendants(info["shell_pid"], process_table())) != 1:
                    raise GuardError("Shell acquired a background job")
                self.api.call("pane.close", pane_id=pid)
                result = {"pane_id": pid, "action": candidate["action"], "status": "closed", "checkpoint": str(checkpoint)}
            else:
                def validate_before_signal():
                    final = self.observe_pane(self.api.call("pane.get", pane_id=pid)["pane"])
                    if final.get("focused") or identity(final) != identity(pane) or activity(final) != activity(pane):
                        raise GuardError("Pane changed before signaling")
                    latest = config_load(self.config_path)
                    if not latest["enabled"]:
                        raise GuardError("Automatic reclamation is paused")
                    records, coordinators = project_records(latest["projects_root"], self.api.path)
                    if records.get(pid) != record or protection(final, record, coordinators, latest):
                        raise GuardError("Pane became protected before signaling")
                result = terminate_scope(scope, roots, validate=validate_before_signal)
                result.update(pane_id=pid, action="hibernate", checkpoint=str(checkpoint),
                              estimated_rss_mib=candidate["rss_mib"], estimated_swap_mib=candidate["swap_mib"])
        except (GuardError, OSError, ValueError) as exc:
            # Nothing was signaled or closed: record the aborted attempt in the same
            # checkpoint, which the next attempt reuses instead of adding another.
            self.mark_checkpoint(checkpoint, {"action": candidate["action"], "status": "aborted", "error": str(exc)})
            raise
        result["reason"] = candidate["reason"]
        self.mark_checkpoint(checkpoint, result)
        return result

    def mark_checkpoint(self, path, outcome):
        saved = read_json(path)
        saved["outcome"] = outcome
        atomic_json(path, saved)

    def checkpoint(self, candidate, pane, record, scope, server, cfg):
        directory = self.directory / "checkpoints"
        directory.mkdir(exist_ok=True, mode=0o700)
        files = sorted(directory.glob("*.json"), reverse=True)
        key = checkpoint_key({"pane": pane, "decision": candidate})
        reuse = None
        for file in files:
            try:
                previous = json.loads(file.read_text())
            except (OSError, ValueError):
                continue
            if checkpoint_key(previous) == key:
                # Reuse the newest checkpoint of this same occupant when its attempt changed nothing.
                if (previous.get("outcome") or {}).get("status") == "aborted":
                    reuse = file
                break
        if not reuse and (len(files) >= cfg["max_checkpoints"] or sum(f.stat().st_size for f in files) >= cfg["checkpoint_limit_mib"] * MIB):
            raise GuardError("Checkpoint budget reached; preserve existing recovery records and stop reclaiming", permanent=True)
        # Visible reads are passive. Asking an idle CLI for application-owned
        # history can scroll its UI and itself invalidate the quiet observation.
        output = self.api.call("pane.read", pane_id=pane["pane_id"], source="visible", lines=200, strip_ansi=True)
        data = {"at": time.time(), "server": server, "socket": self.api.path,
                "pane": pane, "thread": record, "terminal_output": output, "reason": candidate["reason"],
                "processes": [dataclasses.asdict(p) for p in scope.values()], "decision": candidate}
        if candidate["action"] == "hibernate":
            data["resume_args"] = resume_args(pane["agent"], pane["agent_session"])
            data["resume_command"] = self.resume_command(pane["pane_id"])
        existing = sum(f.stat().st_size for f in files if f != reuse)
        if existing + len(json.dumps(data, ensure_ascii=False).encode()) > cfg["checkpoint_limit_mib"] * MIB:
            raise GuardError("Checkpoint budget would be exceeded; automatic action stopped", permanent=True)
        path = reuse or directory / f"{time.time_ns()}-{pane['pane_id'].replace(':', '-')}.json"
        atomic_json(path, data)
        return path

    def audit(self, result, filename="audit.jsonl"):
        path = self.directory / filename
        if path.exists() and path.stat().st_size > 2 * MIB:
            os.replace(path, path.with_suffix(".previous.jsonl"))
        with path.open("a") as out:
            out.write(json.dumps({"at": time.time(), **result}) + "\n")

    def prune(self, apply=False):
        with self.locked():
            plan = prune_checkpoints(self.directory / "checkpoints", apply)
            if apply and plan["remove"]:
                self.audit({"action": "prune-checkpoints", "removed": len(plan["remove"])})
            return plan

    def resume(self, pane_id, verify_seconds=15):
        with self.locked():
            self.api.timeout = config_load(self.config_path)["herdr_timeout_seconds"]
            path, saved = None, None
            for choice in sorted((self.directory / "checkpoints").glob("*.json"), reverse=True):
                data = read_json(choice)
                if data.get("pane", {}).get("pane_id") == pane_id and data.get("outcome", {}).get("action") == "hibernate" \
                        and data.get("outcome", {}).get("status") != "aborted":
                    path, saved = choice, data
                    break
            if not saved:
                raise GuardError("No successful hibernation checkpoint for this pane")
            pane = self.api.call("pane.get", pane_id=pane_id)["pane"]
            original = saved["pane"]
            if self.api.server_identity() != saved["server"] or pane.get("terminal_id") != original.get("terminal_id"):
                raise GuardError("Pane/server was replaced; use the checkpoint's native resume arguments in the original working directory")
            if pane.get("agent"):
                raise GuardError("Pane already has an agent")
            cwd = pane.get("foreground_cwd") or pane.get("cwd")
            original_cwd = original.get("foreground_cwd") or original.get("cwd")
            if cwd != original_cwd:
                raise GuardError("Working directory changed; return to the checkpoint's directory before resuming")
            info = self.api.call("pane.process_info", pane_id=pane_id)["process_info"]
            table = process_table()
            shell = table.get(info.get("shell_pid"))
            if not shell or shell.name not in SHELLS or shell.pgrp != info.get("foreground_process_group_id") or len(descendants(shell.pid, table)) != 1:
                raise GuardError("Pane is not an empty interactive shell")
            # Native CLI validates prompt readiness and refuses a busy pane.
            kind = original["agent"]
            args = resume_args(kind, original["agent_session"])
            session_id = original["agent_session"]["value"]
            name = original.get("name") or f"mg-{hashlib.sha256(pane_id.encode()).hexdigest()[:12]}"
            started = self.api.call("agent.start", pane_id=pane_id, kind=kind, name=name, args=args, timeout_ms=8000)
            verified = self.verify_session(pane_id, kind, session_id, verify_seconds)
            result = {"pane_id": pane_id, "agent": kind, "session_id": session_id, "session_verified": verified,
                      "args": args, "started": started, "checkpoint": str(path)}
            saved["resumed"] = {"at": time.time(), "session_verified": verified}
            atomic_json(path, saved)
            entries = self.registry()
            if entries.pop(pane_id, None) is not None:
                self.save_registry(entries)
            record = saved.get("thread") or {}
            thread = record.get("id") or "unmanaged agent"
            check = ("native session verified" if verified
                     else "herdr has not yet confirmed the native session id; check the pane")
            try:
                result["notified"] = self.notify(config_load(self.config_path), record, "resumed by Memory Guard",
                                                 f"{thread} ({kind} in pane {pane_id}) was resumed with {shlex.join([kind, *args])}; {check}.",
                                                 ["resume", str(path), saved["resumed"]["at"]])
            except (GuardError, OSError, sqlite3.Error) as exc:
                result["notify_error"] = str(exc)
            self.audit({"action": "resume", "pane_id": pane_id, "thread": record.get("id"), "session_verified": verified})
            return result

    def verify_session(self, pane_id, kind, session_id, seconds):
        """Confirm herdr sees the restarted agent on the saved native session."""
        deadline = time.monotonic() + seconds
        while True:
            try:
                agent = self.api.call("agent.get", target=pane_id)["agent"]
                session = agent.get("agent_session") or {}
                if agent.get("agent") == kind and session.get("value") == session_id:
                    return True
            except GuardError:
                pass
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.5)


def failure_signature(pane, record, live):
    """What must change before a failed action is worth trying again."""
    return [identity(pane), pane.get("agent_status"), (record or {}).get("status"), (live or {}).get("group_token")]


def backoff(failures, pane_id, signature, now, cfg, exc, phase):
    count = failures.get(pane_id, {}).get("count", 0) + 1
    delay = min(cfg["failure_backoff_max_seconds"], cfg["failure_backoff_seconds"] * 2 ** min(count - 1, 32))
    failures[pane_id] = {"count": count, "error": str(exc)[:300], "at": now, "next_at": now + delay,
                         "permanent": getattr(exc, "permanent", False), "signature": signature, "phase": phase}
    return delay


def terminate_scope(scope, roots, validate=None):
    """Bind pidfds BEFORE signaling. Never use killpg, a PID-only fallback, or SIGKILL."""
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise GuardError("Linux pidfd support is required; no unsafe PID fallback")
    if any(is_app_server(proc) for proc in scope.values()):
        raise GuardError("Foreground scope contains a shared Codex app-server")
    fds = {}
    try:
        for pid, expected in scope.items():
            fd = os.pidfd_open(pid)
            fds[pid] = fd
            actual = read_proc(pid)
            if not actual or (actual.start, actual.ppid, actual.pgrp) != (expected.start, expected.ppid, expected.pgrp):
                raise GuardError("PID identity changed before signaling")
        if validate:
            validate()
        # Give the agent a chance to flush its native session and reap its children.
        for pid in roots:
            signal.pidfd_send_signal(fds[pid], signal.SIGTERM)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and any(read_proc(p) for p in roots):
            time.sleep(0.1)
        # Only children captured before the signal are eligible, including reparented MCPs.
        for pid, fd in fds.items():
            if pid not in roots:
                with contextlib.suppress(ProcessLookupError):
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and any(read_proc(p) for p in scope):
            time.sleep(0.1)
        remaining = [p for p in scope if (current := read_proc(p)) and current.start == scope[p].start]
        return {"signaled_processes": len(fds), "remaining_pids": remaining,
                "status": "partial" if remaining else "hibernated"}
    finally:
        for fd in fds.values():
            os.close(fd)


def systemd_quote(value):
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def service(guard, action):
    unit = f"herdr-memory-guard-{guard.key}.service"
    if action == "start":
        folder = Path.home() / ".config/systemd/user"
        folder.mkdir(parents=True, exist_ok=True)
        argv = [sys.executable, str(Path(__file__).resolve()), "run", "--socket", guard.api.path,
                "--config-dir", str(guard.config_dir), "--state-dir", str(guard.state_dir)]
        content = "\n".join([
            "[Unit]", "Description=Herdr Memory Guard", "After=default.target", "", "[Service]", "Type=simple",
            "ExecStart=" + " ".join(systemd_quote(a) for a in argv), "Restart=on-failure", "RestartSec=30",
            "UMask=0077", "MemoryMax=128M", "CPUQuota=10%", "TasksMax=32", "NoNewPrivileges=true",
            "", "[Install]", "WantedBy=default.target", ""])
        (folder / unit).write_text(content)
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True, timeout=15)
        subprocess.run(["systemctl", "--user", "enable", "--now", unit], check=True, timeout=15)
        # Pick up an updated installed checkout even when the service was already active.
        subprocess.run(["systemctl", "--user", "restart", unit], check=True, timeout=15)
    elif action == "stop":
        subprocess.run(["systemctl", "--user", "disable", "--now", unit], check=True, timeout=15)
    return {"service": unit, "action": action}


def monitor_runaways(guard, stop, authorized):
    last_error = None
    while not stop.is_set():
        start = time.monotonic()
        interval = DEFAULTS["runaway_sample_seconds"]
        try:
            interval = config_load(guard.config_path)["runaway_sample_seconds"]
            guard.runaway_cycle(apply=True, authorized=authorized)
            last_error = None
        except (GuardError, OSError, ValueError, sqlite3.Error) as exc:
            if str(exc) != last_error:
                last_error = str(exc)
                print(f"memory-guard: procfs monitor: {exc}", file=sys.stderr, flush=True)
        stop.wait(max(0.1, interval - (time.monotonic() - start)))


def run_daemon(guard):
    with (guard.directory / "daemon.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        stop, authorized = threading.Event(), threading.Event()
        monitor = threading.Thread(target=monitor_runaways, args=(guard, stop, authorized), daemon=True)
        monitor.start()
        try:
            with contextlib.suppress(GuardError, OSError, ValueError):
                removed = guard.prune(apply=True)["remove"]
                if removed:
                    print(f"memory-guard: pruned {len(removed)} duplicate checkpoints of attempts that changed nothing", flush=True)
            while True:
                interval = DEFAULTS["interval_seconds"]
                try:
                    cfg = config_load(guard.config_path)
                    interval = cfg["interval_seconds"]
                    guard.api.timeout = cfg["herdr_timeout_seconds"]
                    if not plugin_enabled(guard.api):
                        return
                    authorized.set()
                    report = guard.cycle(apply=True)
                    for a in report["actions"]:
                        who = "/".join(x for x in (a.get("project"), a.get("thread")) if x) or "unmanaged"
                        outcome = f"FAILED: {a['error']} (retry {a['retry']})" if "error" in a else a.get("status", "done")
                        print(f"memory-guard: {a['action']} {a['pane_id']} ({who}): {outcome}. Reason: {a.get('reason')}", flush=True)
                except Exception as exc:
                    # Preserve procfs monitoring and the last positive plugin check across socket outages.
                    guard.publish_status({"at": time.time(), "error": str(exc)})
                    print(f"memory-guard: {exc}", file=sys.stderr, flush=True)
                time.sleep(interval)
        finally:
            authorized.clear()
            stop.set()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["once", "run", "start", "stop", "enable", "pause", "status", "protect", "unprotect", "resume", "prune-checkpoints"])
    parser.add_argument("--socket", default=os.environ.get("HERDR_SOCKET_PATH", "~/.config/herdr/herdr.sock"))
    parser.add_argument("--config-dir", default=os.environ.get("HERDR_PLUGIN_CONFIG_DIR", f"~/.config/herdr/plugins/config/{PLUGIN}"))
    parser.add_argument("--state-dir", default=os.environ.get("HERDR_PLUGIN_STATE_DIR", f"~/.local/state/herdr-memory-guard"))
    parser.add_argument("--pane", default=os.environ.get("HERDR_PANE_ID"))
    parser.add_argument("--apply", action="store_true", help="once only: enforce if config.enabled is true")
    parser.add_argument("--json", action="store_true", help="once only: print the full JSON report instead of the per-pane table")
    args = parser.parse_args()
    os.umask(0o077)
    guard = Guard(API(Path(args.socket).expanduser()), Path(args.config_dir).expanduser().resolve(), Path(args.state_dir).expanduser().resolve())
    if args.command in {"enable", "pause", "protect", "unprotect"}:
        with guard.locked():
            cfg = config_load(guard.config_path)
            if args.command in {"protect", "unprotect"}:
                if not args.pane:
                    raise GuardError("Provide --pane or invoke this action in a pane")
                panes = set(cfg["protected_panes"])
                (panes.add if args.command == "protect" else panes.discard)(args.pane)
                cfg["protected_panes"] = sorted(panes)
            else:
                cfg["enabled"] = args.command == "enable"
            atomic_json(guard.config_path, cfg)  # also drops deprecated settings
        print(json.dumps({"enabled": cfg["enabled"], "protected_panes": cfg["protected_panes"]}))
    elif args.command in {"start", "stop"}:
        print(json.dumps(service(guard, args.command)))
    elif args.command == "status":
        print(json.dumps({"config": config_load(guard.config_path), "state_dir": str(guard.directory),
                          "latest": read_json(guard.status_path), "runaways": read_json(guard.runaway_path),
                          "notices_pending": guard.notices.pending()}, indent=2))
    elif args.command == "resume":
        if not args.pane:
            raise GuardError("Provide --pane or invoke Resume in a hibernated pane")
        print(json.dumps(guard.resume(args.pane)))
    elif args.command == "once":
        runaways = guard.runaway_cycle(args.apply)
        try:
            report = guard.cycle(args.apply)
        except (GuardError, OSError, ValueError) as exc:
            cfg = config_load(guard.config_path)
            report = {"at": time.time(), "enabled": cfg["enabled"], "apply": args.apply,
                      "memory": runaways["memory"], "pressure": runaways["pressure"],
                      "headroom": headroom(runaways["memory"], cfg), "error": str(exc), "agents": 0,
                      "protected": {}, "decisions": [], "actions": []}
        report["runaways"] = runaways
        print(json.dumps(report, indent=2) if args.json else render(report))
    elif args.command == "prune-checkpoints":
        # Dry run unless --apply; never removes successful hibernation records.
        print(json.dumps(guard.prune(args.apply), indent=2))
    else:
        run_daemon(guard)


if __name__ == "__main__":
    try:
        main()
    except (GuardError, OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f"memory-guard: {exc}", file=sys.stderr)
        sys.exit(1)
