import dataclasses
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guard as g


class RunawayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.socket = str(self.root / "unused.sock")
        self.guard = g.Guard(Mock(path=self.socket), self.root / "config", self.root / "state")
        self.config = {"enabled": True, "projects_root": str(self.root / "projects")}
        self.pane = "w1:p2"
        self.binding = (self.socket, self.pane)
        self.proc = g.Proc(500, 400, 500, 400, 5, 0, 3 * 1024 * g.MIB, 0, "codex", 1, 500)
        self.project("demo", "w1:p1")
        threads = self.root / "projects/demo/threads"
        threads.mkdir()
        (threads / "t-0001.toml").write_text(
            f'id = "t-0001"\npane_id = "{self.pane}"\nworktree_path = {json.dumps(str(self.root))}\n')
        for name, value in {
            "linux_memory_sample": {"available_percent": 45, "available_mib": 12000,
                                    "psi_some_avg10": 0, "swap_used_mib": 0},
            "pane_binding": self.binding,
            "proc_args": [b"codex", b"resume"],
        }.items():
            self.start_patch(g, name, return_value=value)

    def start_patch(self, module, name, **kwargs):
        patcher = patch.object(module, name, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def project(self, slug, pane):
        folder = self.root / "projects" / slug
        g.atomic_json(folder / ".state/coordinator.json", {"socket": self.socket, "pane_id": pane})
        (folder / "PROJECT.md").touch()

    def cycle(self, at, rss_mib, *, start=5, apply=True, authorized=None):
        g.atomic_json(self.guard.config_path, self.config)
        proc = dataclasses.replace(self.proc, rss=rss_mib * g.MIB, start=start)
        with patch.object(g, "process_table", return_value={proc.pid: proc}) as table, \
                patch.object(g.time, "monotonic", return_value=at):
            report = self.guard.runaway_cycle(apply=apply, authorized=authorized)
        self.assertEqual(table.call_args_list[0].kwargs, {"with_swap": False, "names": g.AGENTS})
        return report

    def inbox(self, slug="demo"):
        return list((self.root / "projects" / slug / "inbox").glob("*.md"))

    def test_samples_and_notifies_without_socket_or_normal_cycle_lock(self):
        signal_runaway = self.start_patch(self.guard, "signal_runaway")
        self.assertFalse(self.cycle(100, 3000)["events"])
        finished = threading.Event()
        reports = []

        def sample():
            reports.append(self.cycle(105, 5000))
            finished.set()

        with self.guard.locked():
            thread = threading.Thread(target=sample)
            thread.start()
            independent = finished.wait(2)
        thread.join(2)
        self.assertTrue(independent, "procfs sampler waited on the ordinary cycle")
        report = reports[0]
        self.assertFalse(report["pressure"])
        self.assertIn("400 MiB/s", report["events"]["500:5"]["reason"])
        self.assertIn("runaway memory process", self.inbox()[0].read_text())
        self.cycle(110, 7000)
        self.assertEqual(len(self.inbox()), 1)
        self.guard.api.call.assert_not_called()
        signal_runaway.assert_not_called()

    def test_pid_reuse_slow_growth_and_stale_samples_are_not_runaways(self):
        self.cycle(100, 3000)
        self.assertFalse(self.cycle(105, 5000, start=6)["events"])
        self.assertFalse(self.cycle(110, 5500, start=6)["events"])
        self.assertFalse(self.cycle(200, 10000, start=6)["events"])
        self.assertFalse(self.inbox())

    def test_app_server_cap_alerts_without_history_and_never_signals(self):
        self.project("other", "w2:p1")
        self.config["terminate_runaway"] = True
        g.proc_args.return_value = [b"codex", b"app-server", b"--listen"]
        g.pane_binding.side_effect = PermissionError()
        signal_runaway = self.start_patch(self.guard, "signal_runaway")
        self.assertFalse(self.cycle(100, 8191)["events"])
        event = self.cycle(105, 8192)["events"]["500:5"]
        self.assertIn("8192 MiB cap", event["reason"])
        self.assertEqual(set(event["notified"]), {"demo", "other"})
        self.assertIsNone(event["pane_id"])
        signal_runaway.assert_not_called()

    def test_dry_run_pause_and_unverified_plugin_never_write_inbox_or_signal(self):
        self.config["terminate_runaway"] = True
        signal_runaway = self.start_patch(self.guard, "signal_runaway")
        self.cycle(100, 3000)
        self.assertTrue(self.cycle(105, 5000, apply=False)["events"])
        self.assertTrue(self.cycle(110, 7000, authorized=threading.Event())["events"])
        self.config["enabled"] = False
        self.assertTrue(self.cycle(115, 9000)["events"])
        self.assertFalse(self.inbox())
        signal_runaway.assert_not_called()

    def test_opt_in_signals_one_verified_pid_once(self):
        self.config["terminate_runaway"] = True
        self.start_patch(os, "pidfd_open", return_value=os.open(os.devnull, os.O_RDONLY))
        send = self.start_patch(signal, "pidfd_send_signal")
        self.start_patch(g, "read_proc", return_value=dataclasses.replace(self.proc, rss=5500 * g.MIB))
        self.start_patch(g, "foreground_worker", return_value=True)
        self.cycle(100, 3000)
        event = self.cycle(105, 5000)["events"]["500:5"]
        self.assertTrue(event["signaled"])
        os.pidfd_open.assert_called_once_with(self.proc.pid)
        self.assertEqual(send.call_args.args[1], signal.SIGTERM)
        self.assertTrue(any("SIGTERM sent" in item.read_text() for item in self.inbox()))
        self.cycle(110, 7000)
        send.assert_called_once()

    def test_signal_rechecks_protection_record_and_pid_identity(self):
        self.config["terminate_runaway"] = True
        self.start_patch(os, "pidfd_open", side_effect=lambda _: os.open(os.devnull, os.O_RDONLY))
        send = self.start_patch(signal, "pidfd_send_signal")
        read_proc = self.start_patch(g, "read_proc", return_value=dataclasses.replace(self.proc, rss=5000 * g.MIB))
        foreground = self.start_patch(g, "foreground_worker", return_value=True)
        arguments = self.proc, self.binding, g.project_records(self.config["projects_root"], self.socket)[0][self.pane], None
        for config, message in [
            ({"protected_projects": ["demo"]}, "protected"),
            ({"protected_panes": [self.pane]}, "protected"),
            ({"terminate_runaway": False}, "disabled"),
        ]:
            with self.subTest(config=config):
                g.atomic_json(self.guard.config_path, self.config | config)
                with self.assertRaisesRegex(g.GuardError, message):
                    self.guard.signal_runaway(*arguments)
        g.atomic_json(self.guard.config_path, self.config | {"protect_coordinators": False})
        g.atomic_json(self.root / "projects/demo/.state/coordinator.json", {"socket": self.socket, "pane_id": self.pane})
        with self.assertRaisesRegex(g.GuardError, "protected"):
            self.guard.signal_runaway(*arguments)
        self.project("demo", "w1:p1")
        read_proc.return_value = dataclasses.replace(read_proc.return_value, start=6)
        with self.assertRaisesRegex(g.GuardError, "no longer"):
            self.guard.signal_runaway(*arguments)
        read_proc.return_value = dataclasses.replace(read_proc.return_value, start=5)
        foreground.return_value = False
        with self.assertRaisesRegex(g.GuardError, "no longer"):
            self.guard.signal_runaway(*arguments)
        send.assert_not_called()

    def test_foreground_ownership_requires_herdr_tty_and_exact_worktree(self):
        shell = g.Proc(400, 300, 400, 400, 4, 0, 0, 0, "bash", 1, 500)
        server = g.Proc(300, 1, 300, 300, 3, 0, 0, 0, "herdr")
        with patch.object(g, "read_proc", side_effect=lambda pid, **_: {400: shell, 300: server}.get(pid)), \
                patch.object(os, "readlink", return_value=str(self.root)) as readlink:
            record = {"worktree_path": str(self.root)}
            self.assertTrue(g.foreground_worker(self.proc, self.binding, record))
            detached = dataclasses.replace(self.proc, tty=0)
            self.assertFalse(g.foreground_worker(detached, self.binding, record))
            readlink.return_value = str(self.root / "other-thread")
            self.assertFalse(g.foreground_worker(self.proc, self.binding, record))

    def test_worker_hosting_app_server_cannot_be_signaled(self):
        self.config["terminate_runaway"] = True
        g.atomic_json(self.guard.config_path, self.config)
        worker = dataclasses.replace(self.proc, rss=5000 * g.MIB)
        daemon = dataclasses.replace(self.proc, pid=501, ppid=worker.pid, tty=0)
        g.proc_args.side_effect = lambda pid, _: [b"codex", b"app-server" if pid == daemon.pid else b"resume"]
        self.start_patch(os, "pidfd_open", side_effect=lambda _: os.open(os.devnull, os.O_RDONLY))
        self.start_patch(g, "read_proc", return_value=worker)
        self.start_patch(g, "foreground_worker", return_value=True)
        self.start_patch(g, "process_table", return_value={worker.pid: worker, daemon.pid: daemon})
        send = self.start_patch(signal, "pidfd_send_signal")
        record = g.project_records(self.config["projects_root"], self.socket)[0][self.pane]
        with self.assertRaisesRegex(g.GuardError, "hosts a shared"):
            self.guard.signal_runaway(worker, self.binding, record, None)
        with self.assertRaisesRegex(g.GuardError, "contains a shared"):
            g.terminate_scope({worker.pid: worker, daemon.pid: daemon}, [worker.pid])
        send.assert_not_called()

    def test_high_and_falling_warns_an_idle_worker_once_per_episode_with_cooldown(self):
        self.config["pressure_idle_seconds"] = 7200
        self.config["early_warning_cooldown_seconds"] = 60
        signal_runaway = self.start_patch(self.guard, "signal_runaway")
        memory = g.linux_memory_sample

        def sample(at, available):
            memory.return_value = memory.return_value | {"available_percent": available}
            g.atomic_json(self.guard.idle_path, {"at": at, "candidates": [
                {"pane_id": self.pane, "project": "demo", "thread": "t-0001", "process": [500, 5],
                 "idle_seconds": 8000, "quiet_seconds": 360},
            ]})
            with patch.object(g.time, "time", return_value=at):
                return self.cycle(at, 5000)

        self.assertFalse(sample(100, 31)["early_warning"])
        first = sample(105, 29)
        self.assertTrue(first["early_warning"])
        self.assertFalse(first["pressure"])
        self.assertIn("idle for 2h13m", self.inbox()[0].read_text())
        self.assertEqual(sample(110, 28)["early_episode"], first["early_episode"])
        self.assertEqual(len(self.inbox()), 1)
        self.assertIsNone(sample(115, 31)["early_episode"])
        sample(120, 29)
        self.assertEqual(len(self.inbox()), 1)
        sample(170, 31)
        sample(175, 29)
        self.assertEqual(len(self.inbox()), 2)
        signal_runaway.assert_not_called()

    def test_notice_survives_inbox_failure_and_victim_exit(self):
        self.cycle(100, 3000)
        project = self.root / "projects/demo"
        with (project / ".state/lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.cycle(105, 5000)
        self.assertFalse(self.inbox())
        self.assertEqual(g.read_json(self.guard.status_path)["notices_pending"], 1)
        # Restart with no matching PID and let the persisted queue retry.
        restarted = g.Guard(self.guard.api, self.guard.config_dir, self.guard.state_dir)
        with patch.object(g, "process_table", return_value={}), patch.object(g.time, "time", return_value=time.time() + 10):
            restarted.runaway_cycle(apply=True)
            restarted.runaway_cycle(apply=True)
        self.assertEqual(g.read_json(restarted.status_path)["notices_pending"], 0)
        self.assertEqual(len(self.inbox()), 1)

    def test_oom_baseline_and_growth_audit_and_notify_dash(self):
        self.project("herdr-dash", "dash:p1")
        sample = {"identity": [3, 4], "count": 1, "cgroup": "/herdr.slice/server.service"}
        counter = self.start_patch(g, "read_oom_counter", return_value=sample)
        victim = {"name": "codex", "pid": 872, "at": 180}
        log = self.start_patch(g, "oom_victims", return_value=[victim])
        root = self.guard.directory / "oom-events"
        self.assertEqual(self.cycle(100, 3000)["oom_kill"], 1)
        self.assertFalse(list(root.glob("*.json")))
        counter.return_value = sample | {"count": 2}
        self.cycle(105, 3000, apply=False)
        self.assertFalse(list(root.glob("*.json")))
        self.cycle(110, 3000)
        self.cycle(115, 3000)
        self.assertEqual(len(list(root.glob("*.json"))), 1)
        self.assertEqual(g.read_json(next(root.glob("*.json")))["victim"], victim)
        self.assertIn("codex (PID 872) was killed at 1970-01-01 00:03:00 UTC", self.inbox("herdr-dash")[0].read_text())
        self.assertFalse(self.inbox())
        log.assert_called_once()
        # Counter replacement starts a baseline. A subsequent rise still
        # produces a notice even when the kernel log identifies no victim.
        counter.return_value = sample | {"identity": [3, 5], "count": 0}
        self.cycle(120, 3000)
        self.assertEqual(len(self.inbox("herdr-dash")), 1)
        counter.return_value = counter.return_value | {"count": 1}
        log.return_value = []
        self.cycle(125, 3000)
        self.assertEqual(len(self.inbox("herdr-dash")), 2)
        self.assertTrue(any("did not identify a matching victim" in item.read_text() for item in self.inbox("herdr-dash")))


class NoticeQueueTests(unittest.TestCase):
    def test_commit_after_inbox_item_was_handled_and_pruned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "demo"
            project.mkdir()
            (project / "PROJECT.md").touch()
            queue = g.NoticeQueue(root)
            item = queue.enqueue("event", root, "demo", "t-0001", "test", "summary")
            original = g.write_inbox

            def published_then_interrupted(*args, **kwargs):
                original(*args, **kwargs)
                handled = project / "inbox/done"
                handled.mkdir()
                path = handled / f"{item}.md"
                (project / "inbox" / path.name).rename(path)
                path.unlink()
                raise RuntimeError("process stopped after publication")

            with patch.object(g, "write_inbox", side_effect=published_then_interrupted):
                with self.assertRaisesRegex(RuntimeError, "stopped after publication"):
                    queue.flush()
            self.assertEqual(queue.pending(), 1)
            restarted = g.NoticeQueue(root)
            restarted.flush()
            self.assertEqual(restarted.pending(), 0)
            self.assertEqual(restarted.enqueue("event", root, "demo", "t-0001", "test", "summary"), item)
            restarted.flush()
            self.assertFalse(list((project / "inbox").glob("*.md")))

    def test_retry_reuses_the_stage_if_inbox_rename_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "demo"
            project.mkdir()
            (project / "PROJECT.md").touch()
            queue = g.NoticeQueue(root)
            item = queue.enqueue("event", root, "demo", "t-0001", "test", "summary")
            with patch.object(g.os, "replace", side_effect=PermissionError("write failed")):
                queue.flush()
            self.assertEqual(queue.pending(), 1)
            inbox = project / "inbox"
            self.assertTrue((inbox / f".{item}.pending").exists())
            with patch.object(g.time, "time", return_value=time.time() + 10):
                g.NoticeQueue(root).flush()
            self.assertEqual(queue.pending(), 0)
            self.assertEqual(list(inbox.glob("*.md")), [inbox / f"{item}.md"])


class OOMSourceTests(unittest.TestCase):
    def test_reads_peer_cgroup_and_keeps_watching_same_inode_after_peer_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            peer = root / "proc/12"
            peer.mkdir(parents=True)
            (peer / "cgroup").write_text("0::/herdr/server\n")
            cgroup = root / "cgroup"
            events = cgroup / "herdr/server/memory.events"
            events.parent.mkdir(parents=True)
            events.write_text("oom 1\noom_kill 1\noom_group_kill 0\n")
            with patch.object(g, "read_proc", return_value=Mock(start=8)):
                first = g.read_oom_counter("boot:12:8", "boot", {}, root / "proc", cgroup)
            self.assertEqual(first["count"], 1)
            events.write_text("oom 2\noom_kill 2\n")
            with patch.object(g, "read_proc", return_value=None):
                second = g.read_oom_counter("boot:12:8", "boot", first, root / "proc", cgroup)
            self.assertEqual(second["count"], 2)
            self.assertIsNone(g.read_oom_counter(None, "boot", first | {"identity": [-1, -1]}, root / "proc", cgroup))

    def test_kernel_log_matches_victim_group_and_keeps_actual_timestamp(self):
        records = [{"__REALTIME_TIMESTAMP": "100500000", "MESSAGE":
                    f"oom-kill:constraint=CONSTRAINT_NONE,task_memcg={group},task=codex,pid={pid},uid=1000"}
                   for group, pid in [("/other", 10), ("/herdr/server/worker", 21)]]
        with patch.object(g.subprocess, "run", return_value=Mock(stdout="\n".join(map(json.dumps, records)))):
            self.assertEqual(g.oom_victims("/herdr/server", 100, 101),
                             [{"at": 100.5, "name": "codex", "pid": 21}])


class SocketTests(unittest.TestCase):
    def request(self, send_reply, timeout=0.2):
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as server:
            server.bind(str(Path(tmp) / "herdr.sock"))
            server.listen(1)
            client = g.API(server.getsockname())
            client.timeout = timeout

            def reply():
                with server.accept()[0] as conn:
                    conn.recv(4096)
                    send_reply(conn)

            thread = threading.Thread(target=reply)
            thread.start()
            try:
                return client.call("pane.process_info", pane_id="w1:p2")
            finally:
                thread.join(2)

    def test_missing_pane_error_retains_code(self):
        reply = b'{"id":"memory-guard","error":{"code":"pane_not_found"}}\n'
        with self.assertRaises(g.GuardError) as ctx:
            self.request(lambda conn: conn.sendall(reply))
        self.assertEqual(ctx.exception.code, "pane_not_found")

    def test_partial_response_cannot_extend_the_call_deadline(self):
        def trickle(conn):
            try:
                for _ in range(15):
                    conn.sendall(b" ")
                    time.sleep(0.03)
            except BrokenPipeError:
                pass

        with self.assertRaises(TimeoutError):
            self.request(trickle)

    def test_response_size_is_capped(self):
        with patch.object(g, "RPC_MAX_BYTES", 64), self.assertRaisesRegex(g.GuardError, "Oversize"):
            self.request(lambda conn: conn.sendall(b" " * 65 + b"\n"))
