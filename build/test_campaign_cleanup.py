#!/usr/bin/env python3
"""Exercise the campaign watchdog with real host processes and blocked helpers."""

import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]


ON_SOURCE = r"""
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) {
        for (;;) pause();
    }
    FILE *pids = fopen(argv[1], "w");
    if (pids == NULL) return 2;
    fprintf(pids, "%ld %ld\n", (long)getpid(), (long)child);
    if (fclose(pids) != 0) return 2;
    struct timespec poll = {0, 10000000};
    while (access(argv[2], F_OK) != 0) nanosleep(&poll, NULL);
    if (kill(child, SIGKILL) != 0) return 2;
    if (waitpid(child, NULL, 0) != child) return 2;
    execl(argv[3], argv[3], (char *)NULL);
    return 2;
}
"""


def functions():
    lines = (ROOT / "build/campaign_trials.sh").read_text().splitlines()
    extracted = []
    for name in ("cleanup", "stop_helpers", "stall_prepare", "stall_watchdog", "stall_release"):
        for start, line in enumerate(lines):
            if re.match(r"^" + name + r"\(\) \{", line):
                end = start
                if not line.rstrip().endswith("}"):
                    while lines[end] != "}":
                        end += 1
                extracted.append("\n".join(lines[start : end + 1]))
                break
        else:
            if name not in ("stall_prepare", "stop_helpers"):
                raise AssertionError(f"missing production function: {name}")
    return "\n".join(extracted)


def running(pid):
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        return False
    return state != "Z"


def wait_for(predicate, seconds=12):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class CampaignCleanup(unittest.TestCase):
    def exercise(self, known_loop, delayed_launcher=False, late_launcher=False, exit_at_claim=False, claim_error=False, exit_at_error=False):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "bin").mkdir()
            (directory / "pidin.py").write_text(
                "#!/usr/bin/env python3\n"
                "import pathlib, subprocess, time\n"
                "allowed = {int(pid) for pid in pathlib.Path('sessions').read_text().split()}\n"
                "allowed.add(int(pathlib.Path('suite.sid').read_text()))\n"
                "rows = subprocess.check_output(['ps', '-eo', 'pid=,ppid=,comm=,sid='], text=True)\n"
                + (
                    "if not pathlib.Path('snapshot.done').exists():\n"
                    "    pathlib.Path('first.snapshot').write_text(rows)\n"
                    "    pathlib.Path('snapshot.done').touch()\n"
                    "    pathlib.Path('loop.gate').touch()\n"
                    "    deadline = time.monotonic() + 5\n"
                    "    while not pathlib.Path('launcher.pid').exists():\n"
                    "        if time.monotonic() >= deadline: raise RuntimeError('late launcher did not start')\n"
                    "        time.sleep(0.01)\n"
                    if late_launcher else ""
                )
                + "for row in rows.splitlines():\n"
                "    pid, parent, name, session = row.split()\n"
                "    if int(session) in allowed:\n"
                "        print(pid, parent, name)\n"
            )
            (directory / "slay.py").write_text(
                "#!/usr/bin/env python3\n"
                "import os, pathlib, signal, sys\n"
                "if sys.argv[-1] == 'radio_rm':\n"
                "    path = pathlib.Path('service.pid')\n"
                "    if path.exists():\n"
                "        try:\n"
                "            os.kill(int(path.read_text()), signal.SIGTERM)\n"
                "        except ProcessLookupError:\n"
                "            pass\n"
            )
            for utility in ("pidin", "slay"):
                (directory / "bin" / utility).symlink_to(
                    directory / f"{utility}.py"
                )
                (directory / f"{utility}.py").chmod(0o755)
            (directory / "radio_rm").write_text(
                "#!/usr/bin/env python3\n"
                "import os, pathlib, signal, sys, time\n"
                "pathlib.Path('service.pid').write_text(str(os.getpid()))\n"
                "with open('service.starts', 'a') as log:\n"
                "    log.write(str(os.getpid()) + '\\n')\n"
                "def stop(signum, frame):\n"
                "    time.sleep(0.3)\n"
                "    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, stop)\n"
                "signal.pause()\n"
            )
            (directory / "radio_rm").chmod(0o755)
            if delayed_launcher:
                (directory / "on.c").write_text(ON_SOURCE)
                subprocess.run(
                    ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                     str(directory / "on.c"), "-o", str(directory / "on")],
                    check=True,
                )
            (directory / "nested.sh").write_text(
                "#!/bin/sh\n"
                "tr a b < input > tr.out &\necho $! > tr.pid\n"
                "sed 's/a/b/' < input > sed.out &\necho $! > sed.pid\n"
                "sh -c 'trap \"\" TERM; read blocked' < input &\n"
                "stuck=$!\necho \"$stuck\" > sh.pid\n"
                "echo ready > helpers.ready\nwait \"$stuck\"\n"
            )
            os.mkfifo(directory / "input")
            os.mkfifo(directory / "sentinel.input")
            variables = "\n".join(
                f"{name}={shlex.quote(str(directory / name.lower()))}"
                for name in (
                    "SPOOL", "HOLDLOG", "SENDS", "BEAT", "SENDOUT", "SENDTMP",
                    "SENDTMP2", "RUNSTMP", "WDPID", "STALLED",
                    "PROCS", "HELPERS", "TEARDOWN",
                )
            )
            if claim_error:
                variables += "\nTEARDOWN=" + shlex.quote(str(directory / "missing/teardown"))
            radio_command = "./on launcher.pid launcher.gate ./radio_rm" if delayed_launcher else "./radio_rm"
            if late_launcher:
                radio_command = "while [ ! -e loop.gate ]; do sleep 0.01; done; " + radio_command
            script = (
                "#!/bin/sh\ncd " + shlex.quote(str(directory)) + " || exit 2\n"
                + variables + "\nWD=\nLOOP=\nSTALL_S=1\n"
                + functions() + "\n"
                + (
                    'touch() {\n'
                    '  if [ "$1" = "$STALLED" ]; then\n'
                    '    echo claimed > owner.claim\n'
                    '    while [ ! -e allow.stop ]; do command sleep 0.01; done\n'
                    '  fi\n'
                    '  command touch "$@"\n'
                    '}\n'
                    if exit_at_claim else ""
                )
                + (
                    'mkdir() {\n'
                    '  command mkdir "$@"; result=$?\n'
                    '  if [ "$result" != 0 ] && [ ! -e claim.error ]; then\n'
                    '    echo error > claim.error\n'
                    '    while [ ! -e allow.claim ]; do command sleep 0.01; done\n'
                    '  fi\n'
                    '  return "$result"\n'
                    '}\n'
                    'kill() {\n'
                    '  if [ "$*" = "$WD" ]; then echo sent > watchdog.term; fi\n'
                    '  command kill "$@"\n'
                    '}\n'
                    if exit_at_error else ""
                )
                + "echo $$ > suite.sid\n"
                "trap cleanup EXIT\ntrap 'exit 1' HUP INT TERM PIPE\n"
                "echo 0 > \"$BEAT\"\n"
                "( trap - EXIT HUP INT TERM PIPE; stall_watchdog $$; "
                "echo $? > watchdog.rc ) &\n"
                "WD=$!\necho \"$WD\" > \"$WDPID\"\n"
                "sleep 0.1\n"
                f"( while [ ! -e stop ]; do {radio_command}; "
                "echo $? >> exits.log; done ) > radio_rm.out 2>&1 &\n"
                "actual_loop=$!\necho \"$actual_loop\" > loop.fixture\n"
                + ('LOOP=$actual_loop\n' if known_loop else "LOOP=\n")
                + "exec 3<> input\n"
                "sh nested.sh &\nstuck=$!\necho \"$stuck\" > nested.pid\n"
                "while [ ! -e helpers.ready ]; do sleep 0.01; done\n"
                "echo ready > ready\n"
                + (
                    "while [ ! -e owner.claim ]; do sleep 0.01; done\nexit 0\n"
                    if exit_at_claim else (
                        "while [ ! -e claim.error ]; do sleep 0.01; done\nexit 0\n"
                        if exit_at_error else 'wait "$stuck"\n'
                    )
                )
            )
            (directory / "suite.sh").write_text(script)
            sentinels = [
                subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, start_new_session=True)
                for command in (
                    ["tr", "a", "b"],
                    ["sed", "s/a/b/"],
                    ["sh", "-c", 'trap "" TERM; read blocked'],
                )
            ]
            suite = None
            try:
                sentinels.append(subprocess.Popen(
                    ["sh", "-c", 'exec 3<> "$1"; tr a b < "$1" > /dev/null & echo $! > "$2"; wait "$!"',
                     "sentinel", str(directory / "sentinel.input"), str(directory / "sentinel-child.pid")],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    start_new_session=True,
                ))
                self.assertTrue(wait_for(lambda: (directory / "sentinel-child.pid").exists()), "sentinel child did not start")
                sentinel_child = int((directory / "sentinel-child.pid").read_text())
                if delayed_launcher:
                    sentinels.append(subprocess.Popen(
                        [str(directory / "on"), "sentinel-launcher.pid", "sentinel.gate", "./radio_rm"],
                        cwd=directory,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL,
                        start_new_session=True,
                    ))
                    self.assertTrue(wait_for(lambda: (directory / "sentinel-launcher.pid").exists()), "sentinel launcher did not start")
                    sentinel_launcher = [int(pid) for pid in (directory / "sentinel-launcher.pid").read_text().split()]
                (directory / "sessions").write_text("\n".join(str(process.pid) for process in sentinels))
                with (directory / "suite.out").open("w") as output:
                    suite = subprocess.Popen(
                        ["sh", str(directory / "suite.sh")],
                        env={**os.environ, "PATH": str(directory / "bin") + ":" + os.environ["PATH"]},
                        stdout=output,
                        stderr=subprocess.STDOUT,
                        start_new_session=True,
                    )
                    self.assertTrue(wait_for(lambda: (directory / "ready").exists()), "fixture did not start")
                    if delayed_launcher and not late_launcher:
                        self.assertTrue(wait_for(lambda: (directory / "launcher.pid").exists()), "typed launcher did not start")
                        launcher = [int(pid) for pid in (directory / "launcher.pid").read_text().split()]
                        for pid in launcher:
                            self.assertEqual(Path(f"/proc/{pid}/comm").read_text().strip(), "on")
                        self.assertFalse((directory / "service.starts").exists(), "service started before gate release")
                    if exit_at_claim:
                        self.assertTrue(wait_for(lambda: (directory / "owner.claim").exists()), "watchdog did not claim teardown")
                        self.assertTrue(wait_for(lambda: Path(f"/proc/{suite.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "T", 2), "losing EXIT removed or failed to preserve the ancestry root")
                        (directory / "allow.stop").touch()
                    if exit_at_error:
                        self.assertTrue(wait_for(lambda: (directory / "watchdog.term").exists()), "EXIT did not try to reap the watchdog")
                        self.assertTrue(running(int((directory / "wdpid").read_text())), "watchdog died during its claim decision")
                        (directory / "allow.claim").touch()
                    self.assertTrue(wait_for(lambda: (directory / "watchdog.rc").exists()), "watchdog did not complete teardown: " + (directory / "suite.out").read_text())
                    self.assertEqual((directory / "watchdog.rc").read_text().strip(), "1")
                    self.assertTrue(wait_for(lambda: suite.poll() is not None), "suite remained alive")
                    self.assertNotEqual(suite.returncode, 0, "stalled suite reported success")
                    for name in ("tr", "sed", "sh", "nested"):
                        pid = int((directory / f"{name}.pid").read_text())
                        self.assertTrue(wait_for(lambda: not running(pid), 2), f"suite {name} survived")
                    loop = int((directory / "loop.fixture").read_text())
                    self.assertTrue(wait_for(lambda: not running(loop), 2), "relaunch loop survived")
                    if delayed_launcher:
                        launcher = [int(pid) for pid in (directory / "launcher.pid").read_text().split()]
                        if late_launcher:
                            snapshot = (directory / "first.snapshot").read_text().splitlines()
                            captured = {int(row.split()[0]) for row in snapshot}
                            self.assertTrue(all(pid not in captured for pid in launcher), "launcher existed before the first snapshot")
                        (directory / "launcher.gate").touch()
                        time.sleep(0.6)
                        self.assertFalse((directory / "service.starts").exists(), "delayed typed launcher started a stray service")
                        for pid in launcher:
                            self.assertFalse(running(pid), "suite typed launcher survived teardown")
                        for pid in sentinel_launcher:
                            self.assertTrue(running(pid), "unrelated typed launcher was killed")
                    else:
                        service = int((directory / "service.pid").read_text())
                        self.assertTrue(wait_for(lambda: not running(service), 2), "service survived")
                        starts = (directory / "service.starts").read_text()
                        time.sleep(0.6)
                        self.assertEqual((directory / "service.starts").read_text(), starts, "service relaunched after teardown")
                        self.assertEqual(len(starts.splitlines()), 1, "cleanup relaunched a stray service")
                    self.assertTrue((directory / "stop").exists(), "watchdog removed the stop marker")
                    self.assertFalse((directory / "teardown").exists(), "watchdog retained its claim")
                    if claim_error:
                        self.assertIn("cannot claim teardown", (directory / "suite.out").read_text())
                    for sentinel in sentinels:
                        self.assertIsNone(sentinel.poll(), f"an unrelated helper was killed: {sentinel.args}")
                    self.assertTrue(running(sentinel_child), "an unrelated helper child was killed")
            finally:
                if suite is not None:
                    try:
                        os.killpg(suite.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    suite.wait(timeout=5)
                for sentinel in sentinels:
                    try:
                        os.killpg(sentinel.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    sentinel.communicate(timeout=5)

    def test_stall_marker_changes_successful_exit_to_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "stalled").touch()
            (directory / "stop").touch()
            (directory / "owned-data").mkdir()
            sentinel = subprocess.Popen(["sleep", "600"])
            try:
                script = (
                    "cd " + shlex.quote(str(directory)) + " || exit 2\n"
                    "STALLED=stalled\nTEARDOWN=teardown\nSPOOL=owned-data\n"
                    f"WD={sentinel.pid}\nLOOP={sentinel.pid}\n"
                    + functions() + "\n"
                    "slay() { echo called > slay.called; }\n"
                    "trap cleanup EXIT\nexit 0\n"
                )
                result = subprocess.run(["sh", "-c", script], timeout=5)
                self.assertNotEqual(result.returncode, 0, "stalled suite kept a successful exit")
                self.assertIsNone(sentinel.poll(), "main cleanup killed a process owned by watchdog teardown")
                self.assertTrue((directory / "stop").exists())
                self.assertTrue((directory / "owned-data").is_dir())
                self.assertFalse((directory / "slay.called").exists())
            finally:
                sentinel.kill()
                sentinel.wait(timeout=5)

    def test_stall_marker_at_watchdog_kill_changes_successful_exit_to_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            variables = "\n".join(
                f"{name}={name.lower()}"
                for name in (
                    "SPOOL", "HOLDLOG", "SENDS", "BEAT", "SENDOUT", "SENDTMP",
                    "SENDTMP2", "RUNSTMP", "WDPID", "STALLED", "PROCS", "HELPERS", "TEARDOWN",
                )
            )
            script = (
                "cd " + shlex.quote(str(directory)) + " || exit 2\n"
                + variables + "\nWD=999999\nLOOP=\n"
                + functions() + "\n"
                'kill() { if [ "$*" = "$WD" ]; then touch "$STALLED"; return 0; fi; command kill "$@"; }\n'
                "wait() { return 0; }\npidin() { :; }\nslay() { :; }\n"
                "trap cleanup EXIT\nexit 0\n"
            )
            result = subprocess.run(["sh", "-c", script], timeout=5)
            self.assertNotEqual(result.returncode, 0, "kill-boundary stall kept a successful exit")

    def test_atomic_teardown_claim_has_one_owner(self):
        for owner in ("normal", "watchdog"):
            with self.subTest(owner=owner), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                variables = "\n".join(
                    f"{name}={name.lower()}"
                    for name in (
                        "SPOOL", "HOLDLOG", "SENDS", "BEAT", "SENDOUT", "SENDTMP",
                        "SENDTMP2", "RUNSTMP", "WDPID", "STALLED", "PROCS", "HELPERS", "TEARDOWN",
                    )
                )
                setup = 'mkdir "$TEARDOWN"\n' if owner == "watchdog" else ""
                script = (
                    "cd " + shlex.quote(str(directory)) + " || exit 2\n"
                    + variables + "\nWD=999999\nLOOP=\nSTALL_S=0\n"
                    + functions() + "\n"
                    'kill() {\n'
                    '  if [ "$*" = "$WD" ]; then\n'
                    '    stall_watchdog "$$"\n'
                    '    echo $? > watchdog.rc\n'
                    '    [ ! -e "$STALLED" ] || touch unexpected-marker\n'
                    '    return 0\n'
                    '  fi\n'
                    '  echo "$*" >> kill.calls\n'
                    '  command kill "$@"\n'
                    '}\n'
                    "sleep() { :; }\nwait() { return 0; }\n"
                    "pidin() { :; }\nslay() { echo called > slay.called; }\n"
                    'echo 0 > "$BEAT"\n'
                    + setup + "trap cleanup EXIT\nexit 0\n"
                )
                process = subprocess.Popen(["sh", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    if owner == "watchdog":
                        self.assertTrue(wait_for(lambda: Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "T", 2), "losing EXIT did not stop for its owner")
                        self.assertTrue((directory / "teardown").is_dir(), "losing EXIT removed its owner's claim")
                        (directory / "teardown").rmdir()
                        process.send_signal(signal.SIGCONT)
                    stderr = process.communicate(timeout=5)[1]
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0 if owner == "normal" else 1)
                self.assertFalse((directory / "teardown").exists())
                self.assertFalse((directory / "stalled").exists())
                self.assertFalse((directory / "unexpected-marker").exists())
                self.assertEqual(stderr, "")
                if owner == "normal":
                    self.assertEqual((directory / "watchdog.rc").read_text().strip(), "0")
                    self.assertTrue((directory / "slay.called").exists())
                    self.assertEqual(len((directory / "kill.calls").read_text().splitlines()), 1)
                    self.assertTrue((directory / "kill.calls").read_text().startswith("-0 "))
                else:
                    self.assertEqual((directory / "kill.calls").read_text().strip(), f"-STOP {process.pid}")
                    self.assertFalse((directory / "slay.called").exists())

    def test_watchdog_fails_closed_when_claim_path_is_uncreatable(self):
        self.exercise(True, claim_error=True)

    def test_exit_during_claim_error_keeps_watchdog_until_capture(self):
        self.exercise(True, claim_error=True, exit_at_error=True)

    def test_cleanup_fails_closed_when_claim_path_is_uncreatable(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            variables = "\n".join(
                f"{name}={name.lower()}"
                for name in (
                    "SPOOL", "HOLDLOG", "SENDS", "BEAT", "SENDOUT", "SENDTMP",
                    "SENDTMP2", "RUNSTMP", "WDPID", "STALLED", "PROCS", "HELPERS",
                )
            )
            script = (
                "cd " + shlex.quote(str(directory)) + " || exit 2\n"
                + variables + "\nTEARDOWN=missing/teardown\nWD=\nLOOP=\n"
                + functions() + "\n"
                "pidin() { :; }\nslay() { echo called > slay.called; }\n"
                "mkdir spool\ntrap cleanup EXIT\nexit 0\n"
            )
            result = subprocess.run(["sh", "-c", script], capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue((directory / "slay.called").exists(), "claim failure skipped cleanup")
            self.assertFalse((directory / "spool").exists())
            self.assertFalse((directory / "missing/teardown").exists())

    def test_startup_rejects_a_surviving_unowned_claim(self):
        source = (ROOT / "build/campaign_trials.sh").read_text()
        start = source.rfind("\n", 0, source.index('rm -rf "$TEARDOWN"')) + 1
        startup = source[start:source.index("STALL_S=")]
        for rm_status, kind in ((0, "directory"), (1, "directory"), (0, "symlink")):
            with self.subTest(rm_status=rm_status, kind=kind), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                if kind == "directory":
                    (directory / "teardown").mkdir()
                else:
                    (directory / "teardown").symlink_to("missing")
                script = (
                    "cd " + shlex.quote(str(directory)) + " || exit 2\n"
                    "TEARDOWN=teardown\n"
                    f"rm() {{ return {rm_status}; }}\n"
                    + startup + "\necho started > started\n"
                )
                result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0, "startup accepted an unowned claim")
                self.assertIn("cannot remove stale teardown claim", result.stderr)
                self.assertFalse((directory / "started").exists())
                self.assertTrue(os.path.lexists(directory / "teardown"))

    def test_exit_after_watchdog_claim_preserves_ancestry_until_capture(self):
        self.exercise(True, delayed_launcher=True, exit_at_claim=True)

    def test_watchdog_stops_launcher_spawned_after_snapshot(self):
        self.exercise(True, delayed_launcher=True, late_launcher=True)

    def test_watchdog_forks_before_loop_assignment(self):
        self.exercise(True)

    def test_watchdog_stops_loop_with_unknown_pid(self):
        self.exercise(False)

    def test_watchdog_stops_pending_typed_launcher(self):
        self.exercise(True, delayed_launcher=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
