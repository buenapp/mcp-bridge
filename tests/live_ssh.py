#!/usr/bin/env python3
"""Local stdio+ssh:// forward tests with a fake ssh on PATH.

Run after the native build: python3 tests/live_ssh.py [binary] --timeout 60.
POSIX only: the fake ssh is a Python script and the scenarios use shell
pipes and signals.
"""

import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time


FAKE_SSH = r'''#!/usr/bin/env python3
import os
import signal
import subprocess
import sys

mode = os.environ.get("FAKE_SSH_MODE", "")
marker = os.environ.get("FAKE_SSH_STDERR", "").encode()
tag = os.environ.get("FAKE_SSH_TAG", "").encode()
chunks = int(os.environ.get("FAKE_SSH_CHUNKS", "0"))
out_line = os.environ.get("FAKE_SSH_STDOUT", "").encode()


def write_err(data):
    sys.stderr.buffer.write(data)
    sys.stderr.buffer.flush()


if mode == "wait-eof-exit0":
    sys.stdin.buffer.read()
    write_err(marker + b"\n")
    sys.exit(0)
elif mode == "normal-shutdown":
    sys.stdin.buffer.read()
    sys.stdout.buffer.write(out_line + b"\n")
    sys.stdout.buffer.flush()
    write_err(marker + b"\n")
    sys.exit(0)
elif mode == "exit255":
    write_err(marker + b"\n")
    sys.exit(255)
elif mode == "signal":
    write_err(marker + b"\n")
    os.kill(os.getpid(), signal.SIGTERM)
    sys.exit(143)
elif mode == "big-output":
    write_err(b"BEGIN-" + tag + b"\n")
    line = b"A" * 63 + b"\n"
    for _ in range(chunks):
        write_err(line)
    write_err(b"END-" + tag + b"\n")
    sys.exit(255)
elif mode == "big-before-stdout":
    write_err(b"BEGIN-" + tag + b"\n")
    line = b"B" * 63 + b"\n"
    for _ in range(chunks):
        write_err(line)
    sys.stdout.buffer.write(out_line + b"\n")
    sys.stdout.buffer.flush()
    write_err(b"END-" + tag + b"\n")
    sys.exit(255)
elif mode == "live":
    write_err(marker + b"\n")
    sys.stdin.buffer.read()
    sys.exit(0)
elif mode == "debug-exit255":
    write_err(marker + b"\n")
    sys.exit(255)
elif mode == "debug-normal":
    write_err(marker + b"\n")
    sys.stdin.buffer.read()
    sys.exit(0)
elif mode == "grandchild-stderr":
    subprocess.Popen(["/bin/sh", "-c", "cat >/dev/null"], stdout=subprocess.DEVNULL)
    write_err(marker + b"\n")
    sys.exit(255)
elif mode == "stdout-closed-alive":
    write_err(marker + b"\n")
    os.close(1)
    import time
    time.sleep(20)
    sys.exit(0)
elif mode == "close-stdout-late-stderr":
    import time
    os.close(1)
    time.sleep(0.4)
    write_err(marker + b"\n")
    sys.exit(255)
elif mode == "stalled-stderr":
    import threading
    import time
    write_err(marker + b"\n")

    def noise():
        line = b"n" * 63 + b"\n"
        for _ in range(4000):
            os.write(2, line)

    threading.Thread(target=noise, daemon=True).start()
    time.sleep(0.5)
    sys.stdout.buffer.write(out_line + b"\n")
    sys.stdout.buffer.flush()
    sys.stdin.buffer.read()
    sys.exit(0)
elif mode in ("burst-live", "burst-reply", "overflow-live"):
    lines = int(os.environ.get("FAKE_SSH_LINES", "4000"))
    sys.stderr.buffer.write((b"n" * 63 + b"\n") * lines)
    sys.stderr.buffer.flush()
    sys.stdin.buffer.read()
    if mode == "burst-reply":
        sys.stdout.buffer.write(out_line + b"\n")
        sys.stdout.buffer.flush()
    if mode == "overflow-live":
        write_err(b"FINAL-OVERFLOW\n")
    else:
        write_err(b"FINAL-MARK\n")
    sys.exit(0 if mode == "burst-reply" else 255)
else:
    sys.exit(97)
'''


class Checks:
    def __init__(self):
        self.count = 0

    def equal(self, actual, expected, label):
        if actual != expected:
            raise AssertionError(
                f"{label}: got {actual!r:.500}, expected {expected!r:.500}"
            )
        self.count += 1

    def true(self, value, label):
        if not value:
            raise AssertionError(f"{label}: condition is false")
        self.count += 1


class Env:
    def __init__(self, root, fakebin, mode, **fake_env):
        self.home = Path(root) / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.env = dict(os.environ)
        for key in list(self.env):
            if "proxy" in key.lower() or key.startswith("MCP_"):
                del self.env[key]
        for key in (
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
        ):
            self.env[key] = str(self.home)
        self.env["PATH"] = f"{fakebin}:{self.env.get('PATH', '/usr/bin:/bin')}"
        self.env["FAKE_SSH_MODE"] = mode
        for key, value in fake_env.items():
            self.env[f"FAKE_SSH_{key.upper()}"] = str(value)


def write_fake_ssh(bin_dir):
    path = Path(bin_dir) / "ssh"
    path.write_text(FAKE_SSH, encoding="utf-8")
    path.chmod(0o755)


def bridge_cmd(binary, url, args):
    return [binary, url, *args]


def run_bridge(binary, env, url, args, stdin_data=b"", timeout=10):
    return subprocess.run(
        bridge_cmd(binary, url, args),
        input=stdin_data,
        capture_output=True,
        env=env,
        timeout=timeout,
    )


def debug_log_path(env, url):
    digest = hashlib.sha256(url.encode()).hexdigest()
    return env.home / "mcp-bridge" / "tokens" / f"{digest}_debug.log"


def check_ssh_stderr(binary):
    checks = Checks()
    url = "stdio+ssh://fakeuser@fakehost/opt/bin/fake-mcp"
    with tempfile.TemporaryDirectory(prefix="mcp-ssh-test-") as root:
        fakebin = Path(root) / "bin"
        fakebin.mkdir()
        write_fake_ssh(fakebin)

        print("stage=ssh-silent-exit-codes", flush=True)
        env0 = Env(root + "/c0", fakebin, "wait-eof-exit0", stderr="NORMAL-NOTE")
        res = run_bridge(binary, env0.env, url, ["--silent"], stdin_data=b"{}\n")
        checks.equal(res.returncode, 0, "exit 0 with stderr exits 0")
        checks.equal(res.stderr, b"", "exit 0 stderr output is discarded under --silent")
        checks.equal(res.stdout, b"", "exit 0 leaves stdout clean")

        env255 = Env(root + "/c255", fakebin, "exit255", stderr="SSH255-NOTE")
        res = run_bridge(binary, env255.env, url, ["--silent"])
        checks.true(b"SSH255-NOTE\n" in res.stderr, "exit 255 flushes captured stderr under --silent")
        checks.true(res.stderr.startswith(b"SSH255-NOTE"), "exit 255 output is the captured text")

        envsig = Env(root + "/csig", fakebin, "signal", stderr="SIGNAL-NOTE")
        res = run_bridge(binary, envsig.env, url, ["--silent"])
        checks.true(b"SIGNAL-NOTE\n" in res.stderr, "signal death flushes captured stderr")

        print("stage=ssh-silent-capture-limits", flush=True)
        envbig = Env(
            root + "/cbig",
            fakebin,
            "big-output",
            stderr="unused",
            tag="CAP",
            chunks="3500",
        )
        res = run_bridge(binary, envbig.env, url, ["--silent"], timeout=15)
        checks.true(b"dropped" in res.stderr, "over-cap stderr says earlier output was dropped")
        checks.true(b"END-CAP\n" in res.stderr, "over-cap stderr keeps the tail marker")
        checks.true(b"BEGIN-CAP" not in res.stderr, "over-cap stderr drops the start marker")
        checks.true(
            len(res.stderr) <= 64 * 1024 + 256,
            "over-cap stderr keeps at most the last 64 KiB plus the notice",
        )

        envbs = Env(
            root + "/cbs",
            fakebin,
            "big-before-stdout",
            stderr="unused",
            tag="FLOW",
            chunks="3000",
            stdout='{"jsonrpc":"2.0","id":1,"result":{"ok":true}}',
        )
        res = run_bridge(binary, envbs.env, url, ["--silent"], timeout=15)
        checks.equal(
            res.stdout,
            b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n',
            "large stderr before stdout still forwards the stdout line",
        )
        checks.true(b"dropped" in res.stderr and b"END-FLOW" in res.stderr,
                    "large stderr before stdout was drained and captured")

        print("stage=ssh-normal-and-grandchild", flush=True)
        envnorm = Env(
            root + "/cnorm",
            fakebin,
            "normal-shutdown",
            stderr="NORMAL-QUIET",
            stdout='{"jsonrpc":"2.0","id":2,"result":{}}',
        )
        res = run_bridge(
            binary,
            envnorm.env,
            url,
            ["--silent"],
            stdin_data=b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n',
        )
        checks.equal(
            res.stdout,
            b'{"jsonrpc":"2.0","id":2,"result":{}}\n',
            "stdin EOF half-close lets the ssh reply still arrive",
        )
        checks.equal(res.stderr, b"", "normal stdin EOF shutdown discards captured stderr")
        checks.equal(res.returncode, 0, "normal stdin EOF shutdown exits 0")

        envgc = Env(root + "/cgc", fakebin, "grandchild-stderr", stderr="GRANDCHILD-NOTE")
        try:
            res = run_bridge(binary, envgc.env, url, ["--silent"], timeout=5)
            checks.true(b"GRANDCHILD-NOTE\n" in res.stderr,
                        "child exit flushes stderr without waiting for a grandchild EOF")
        except subprocess.TimeoutExpired:
            raise AssertionError("bridge waited unbounded for grandchild-held stderr")

        print("stage=ssh-stdout-eof-deadline", flush=True)
        envclosed = Env(root + "/cclosed", fakebin, "stdout-closed-alive", stderr="BRIDGE-KILLED")
        begin = time.monotonic()
        try:
            res = run_bridge(binary, envclosed.env, url, ["--silent"], timeout=8)
        except subprocess.TimeoutExpired:
            raise AssertionError("stdout EOF deadline kills live ssh within the 2 second grace")
        elapsed = time.monotonic() - begin
        checks.true(elapsed >= 1.5, "stdout EOF waits before killing a live ssh")
        checks.true(elapsed < 6.0, "stdout EOF kills a live ssh after the 2 second grace")
        checks.equal(res.stderr, b"", "bridge-killed ssh stderr is discarded under --silent")

        envlate = Env(root + "/clate", fakebin, "close-stdout-late-stderr", stderr="LATE-STDERR")
        res = run_bridge(binary, envlate.env, url, ["--silent"], timeout=8)
        checks.true(b"LATE-STDERR\n" in res.stderr,
                    "stderr arriving just after stdout EOF is still captured and flushed")

        print("stage=ssh-stalled-stderr", flush=True)
        stall_out = '{"jsonrpc":"2.0","id":1,"result":{}}'
        envstall = Env(
            root + "/cstall",
            fakebin,
            "stalled-stderr",
            stderr="STALL-MARK",
            stdout=stall_out,
        )
        proc = subprocess.Popen(
            bridge_cmd(binary, url, []),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=envstall.env,
        )
        try:
            ready, _, _ = select.select([proc.stdout], [], [], 5.0)
            checks.true(bool(ready), "stdout reply arrives while inherited ssh stderr is unread")
            line = proc.stdout.readline() if ready else b""
            checks.equal(line, stall_out.encode() + b"\n", "stalled stderr leaves the stdout reply intact")
            proc.stdin.close()
            checks.equal(proc.wait(timeout=5), 0, "stalled stderr exits cleanly after stdin EOF")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    stream.close()
                except Exception:
                    pass

        envstall_dbg = Env(
            root + "/cstall-dbg",
            fakebin,
            "stalled-stderr",
            stderr="STALL-DEBUG-MARK",
            stdout=stall_out,
        )
        unread_err = b""
        proc = subprocess.Popen(
            bridge_cmd(binary, url, ["--debug", "--verbose"]),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=envstall_dbg.env,
        )
        try:
            ready, _, _ = select.select([proc.stdout], [], [], 5.0)
            checks.true(bool(ready), "--debug --verbose stdout reply arrives while stderr is unread")
            line = proc.stdout.readline() if ready else b""
            checks.equal(line, stall_out.encode() + b"\n",
                         "--debug --verbose stalled stderr leaves stdout intact")
            proc.stdin.close()
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                raise AssertionError(
                    "--debug --verbose unread stderr exits within the 2 second deadline")
            checks.equal(code, 0, "--debug --verbose stalled stderr exits after stdin EOF")
            unread_err = proc.stderr.read()
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    stream.close()
                except Exception:
                    pass
        dbg_stall = debug_log_path(envstall_dbg, url)
        checks.true(dbg_stall.is_file(), "--debug --verbose stalled stderr creates the debug log")
        if dbg_stall.is_file():
            data = dbg_stall.read_bytes()
            checks.true(b"STALL-DEBUG-MARK" in data, "--debug log keeps drained ssh stderr")
            checks.true(len(data) > 200 * 1024, "--debug log kept draining past the pipe buffer")
            checks.true(b"DIAG runForward: shutdownStdio done, exiting 0" in data,
                        "--debug log keeps post-deadline verbose messages")
        checks.true(b"DIAG runForward: shutdownStdio done" not in unread_err,
                    "post-deadline verbose messages are not written to unread stderr")

        envstall_read = Env(
            root + "/cstall-dbg-read",
            fakebin,
            "stalled-stderr",
            stderr="VERBOSE-READ-MARK",
            stdout=stall_out,
        )
        proc = subprocess.Popen(
            bridge_cmd(binary, url, ["--debug", "--verbose"]),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=envstall_read.env,
        )
        read_chunks = []
        try:
            def drain_verbose():
                while True:
                    chunk = proc.stderr.read(65536)
                    if not chunk:
                        return
                    read_chunks.append(chunk)

            reader = threading.Thread(target=drain_verbose, daemon=True)
            reader.start()
            ready, _, _ = select.select([proc.stdout], [], [], 5.0)
            checks.true(bool(ready), "--debug --verbose reading client gets the stdout reply")
            line = proc.stdout.readline() if ready else b""
            checks.equal(line, stall_out.encode() + b"\n",
                         "--debug --verbose reading client reply is intact")
            proc.stdin.close()
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                raise AssertionError("--debug --verbose reading client exits within the deadline")
            checks.equal(code, 0, "--debug --verbose reading client exits cleanly")
            reader.join(timeout=5)
            read_err = b"".join(read_chunks)
            checks.true(b"VERBOSE-READ-MARK" in read_err,
                        "reading client still gets ssh stderr with --verbose")
            checks.true(read_err.endswith(b"DIAG runForward: shutdownStdio done, exiting 0\n"),
                        "reading client gets the last verbose message on stderr")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    stream.close()
                except Exception:
                    pass

        print("stage=ssh-live-queue", flush=True)
        noise_line = b"n" * 63 + b"\n"
        burst_expected = noise_line * 4000 + b"FINAL-MARK\n"
        replay = '{"jsonrpc":"2.0","id":1,"result":{}}'

        def spawn_burst(name, mode, args, **fake_env):
            env = Env(root + "/" + name, fakebin, mode, **fake_env)
            proc = subprocess.Popen(
                bridge_cmd(binary, url, args),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env.env,
            )
            proc.stdin.close()
            return proc

        def drain_stream(stream, chunks):
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    return
                chunks.append(chunk)

        def collect(proc, timeout=10):
            chunks = []
            reader = threading.Thread(target=drain_stream, args=(proc.stderr, chunks), daemon=True)
            reader.start()
            try:
                code = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            reader.join(timeout=5)
            out = proc.stdout.read()
            proc.stdout.close()
            proc.stderr.close()
            return code, out, b"".join(chunks)

        proc = spawn_burst("clive-q", "burst-live", ["--debug"])
        try:
            code, out, err = collect(proc)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        checks.equal(err, burst_expected, "--debug reading client gets the 256 KiB burst complete and in order")
        checks.equal(len(err), len(burst_expected), "--debug live queue preserves every burst byte")
        checks.equal(out, b"", "--debug burst leaves stdout clean")
        checks.equal(code, 0, "--debug burst bridge exits cleanly")

        proc = spawn_burst("clate-q", "burst-live", ["--debug"])
        try:
            time.sleep(0.6)
            code, out, err = collect(proc)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        checks.equal(err, burst_expected, "late reader still gets the complete 256 KiB burst in order")
        checks.equal(len(err), len(burst_expected), "late reader loses nothing from the bounded queue")
        checks.equal(code, 0, "late reader bridge exits cleanly")

        proc = spawn_burst("cover-q", "overflow-live", ["--debug"], lines="26000")
        try:
            time.sleep(0.4)
            code, out, err = collect(proc)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        checks.true(err.endswith(b"FINAL-OVERFLOW\n"), "overflow queue drops oldest and keeps the final text")
        checks.equal(err.count(b"live output was dropped"), 1,
                     "overflow queue writes exactly one dropped notice")
        checks.true(err.count(noise_line) < 26000 and len(err) < 2 * 1024 * 1024,
                    "overflow queue stays bounded")
        checks.true(err.count(noise_line) > 12000, "overflow queue keeps the newest tail burst")

        envnever = Env(root + "/cnever", fakebin, "burst-live")
        proc = subprocess.Popen(
            bridge_cmd(binary, url, ["--debug"]),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=envnever.env,
        )
        proc.stdin.close()
        begin = time.monotonic()
        try:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                raise AssertionError("bridge exits within the 2 second deadline while stderr is unread")
            elapsed = time.monotonic() - begin
            checks.true(elapsed < 4.0, "unread live stderr finishes within the 2 second deadline")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()
            proc.stderr.close()

        envfile = Env(root + "/cfile", fakebin, "burst-live")
        stderr_path = Path(root) / "stderr-file.log"
        with open(stderr_path, "wb") as stderr_file:
            proc = subprocess.Popen(
                bridge_cmd(binary, url, ["--debug"]),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                env=envfile.env,
            )
            proc.stdin.close()
            try:
                checks.equal(proc.wait(timeout=10), 0, "regular file stderr run exits cleanly")
                flags_after = fcntl.fcntl(stderr_file.fileno(), fcntl.F_GETFL)
                checks.equal(flags_after & os.O_NONBLOCK, 0, "regular file stderr O_NONBLOCK is restored")
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                proc.stdout.close()
        checks.equal(stderr_path.read_bytes(), burst_expected,
                     "regular file stderr gets the complete burst and final marker")

        envtwo = Env(root + "/ctwo", fakebin, "burst-reply", stdout=replay)
        proc = subprocess.Popen(
            bridge_cmd(binary, url, ["--debug"]),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=envtwo.env,
        )
        proc.stdin.close()
        try:
            combined = proc.stdout.read()
            checks.equal(proc.wait(timeout=10), 0, "2>&1 stderr/stdout run exits cleanly")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()
        reply_line = replay.encode() + b"\n"
        checks.equal(len(combined), len(noise_line) * 4000 + len(reply_line) + len(b"FINAL-MARK\n"),
                     "2>&1 delivers every stdout and stderr byte together")
        checks.equal(combined.count(noise_line), 4000, "2>&1 keeps all 4000 noise lines")
        checks.true(reply_line in combined and b"FINAL-MARK\n" in combined,
                    "2>&1 keeps the stdout reply and final stderr marker")

        envhooked = Env(root + "/chook", fakebin, "debug-exit255", stderr="HOOK-MARK")
        proc = subprocess.Popen(
            bridge_cmd(binary, url, ["--debug"]),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=envhooked.env,
        )
        try:
            chunks = []
            reader = threading.Thread(target=drain_stream, args=(proc.stderr, chunks), daemon=True)
            reader.start()
            checks.equal(proc.wait(timeout=5), 1, "open stdin abnormal exit exits 1")
            reader.join(timeout=5)
            hook_err = b"".join(chunks)
            proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        checks.true(b"HOOK-MARK\n" in hook_err, "bridge stderr marker is queued with ssh stderr")
        checks.true(b"remote endpoint closed" in hook_err,
                    "ulog bridge message routes through the live stderr queue")

        print("stage=ssh-live-and-debug", flush=True)
        envlive = Env(root + "/clive", fakebin, "live", stderr="LIVE-LINE")
        proc = subprocess.Popen(
            bridge_cmd(binary, url, []),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=envlive.env,
        )
        try:
            ready, _, _ = select.select([proc.stderr], [], [], 3.0)
            checks.true(bool(ready), "without --silent ssh stderr appears while still running")
            line = proc.stderr.readline() if ready else b""
            checks.equal(line, b"LIVE-LINE\n", "live ssh stderr line is relayed verbatim")
            proc.stdin.close()
            out = proc.stdout.read()
            err = proc.stderr.read()
            checks.equal(proc.wait(timeout=5), 0, "live test normal shutdown exits 0")
            checks.equal(out, b"", "live test leaves stdout empty")
            checks.equal(err, b"", "live ssh stderr is not repeated")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()

        envdbg = Env(root + "/cdbg", fakebin, "debug-exit255", stderr="DEBUG-SILENT-MARK")
        res = run_bridge(binary, envdbg.env, url, ["--silent", "--debug"])
        checks.true(b"DEBUG-SILENT-MARK\n" in res.stderr,
                    "--silent --debug still flushes abnormal captured stderr")
        dbg = debug_log_path(envdbg, url)
        checks.true(dbg.is_file(), "--debug creates the debug log for the ssh target")
        if dbg.is_file():
            checks.true(b"DEBUG-SILENT-MARK" in dbg.read_bytes(),
                        "--debug logs ssh stderr with --silent")

        envdbg2 = Env(root + "/cdbg2", fakebin, "debug-normal", stderr="DEBUG-LIVE-MARK")
        res = run_bridge(binary, envdbg2.env, url, ["--debug"], stdin_data=b"{}\n")
        checks.true(b"DEBUG-LIVE-MARK\n" in res.stderr,
                    "--debug without --silent relays ssh stderr live")
        dbg2 = debug_log_path(envdbg2, url)
        checks.true(dbg2.is_file(), "--debug without --silent creates the debug log")
        if dbg2.is_file():
            checks.true(b"DEBUG-LIVE-MARK" in dbg2.read_bytes(),
                        "--debug logs ssh stderr without --silent")

        print(f"PASS: {checks.count} assertions; ssh --silent capture, exit status, signal, 64 KiB cap, grandchild bound, live queue/drop, regular file, 2>&1, --debug/--verbose log", flush=True)
    return checks.count


def main():
    parser = argparse.ArgumentParser(description="Local stdio+ssh:// stderr regression")
    parser.add_argument("binary", nargs="?", default=str(Path(__file__).resolve().parents[1] / "zig-out" / "bin" / ("mcp-bridge.exe" if os.name == "nt" else "mcp-bridge")))
    parser.add_argument("--timeout", type=float, default=60)
    args = parser.parse_args()
    if os.name == "nt":
        print("SKIP: live_ssh.py is POSIX-only", file=sys.stderr)
        return 0
    binary = str(Path(args.binary).resolve())
    if not Path(binary).is_file():
        parser.error(f"binary not found: {binary}")
    # The outer watchdog is intentionally simple: each scenario has its own
    # subprocess timeout, and this guard covers the whole suite.
    deadline = time.monotonic() + args.timeout
    count = check_ssh_stderr(binary)
    if time.monotonic() > deadline:
        raise AssertionError("live_ssh suite exceeded --timeout")
    return 0 if count else 1


if __name__ == "__main__":
    sys.exit(main())
