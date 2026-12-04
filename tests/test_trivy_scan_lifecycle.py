"""Tests for the Trivy scan lifecycle hardening.

Covers the acceptance invariants of the cancellation/timeout/lock task:

* cancel a running local scan -> the Trivy child process tree is killed, the
  job is recorded as ``cancelled`` and the cache lock is immediately reusable;
* cancel while queued for the lock -> prompt ``cancelled`` result, no deadlock;
* timeout -> a distinct ``timeout`` state is returned and the child is killed
  rather than abandoned;
* remote Trivy mode (``scannerUrl`` set) -> the ``--server`` argv is used and
  the local lock file is never created;
* two concurrent local scans -> strictly serial execution (no overlapping
  fake-Trivy intervals) and the lock is re-acquirable afterwards;
* the lock is released after a scanner exception and is reclaimed by the OS
  when the lock-holding process dies hard (no unlock/close);
* the HTTP cancel endpoint drives the worker to ``cancelled`` and no
  vulnerability result cache (memory or per-image file) is written;
* the worker maps scanner ``cancelled``/``timeout`` results to the matching
  job statuses without retries or cache writes;
* ``/api/scan-status`` exposes the distinct terminal statuses and
  ``cancelable`` flag.

The tests drive a real fake ``trivy`` executable (a small Python worker behind
a platform launcher on PATH), so cancellation/timeout exercise actual process
termination and OS lock semantics rather than mocks.
"""

import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The fake Trivy worker. It behaves like a long-running CLI: records its pid
# and readiness, optionally logs START/END intervals, answers ``--version``
# for the scanner health check, sleeps for FAKE_TRIVY_SLEEP seconds and then
# emits a valid empty Trivy JSON report. Killed mid-sleep it simply dies.
WORKER_SOURCE = r'''
import json
import os
import sys
import time

pidfile = os.environ.get("FAKE_TRIVY_PIDFILE")
readyfile = os.environ.get("FAKE_TRIVY_READYFILE")
logfile = os.environ.get("FAKE_TRIVY_LOG")
argvfile = os.environ.get("FAKE_TRIVY_ARGVFILE")
sleep_s = float(os.environ.get("FAKE_TRIVY_SLEEP", "30"))

if argvfile:
    with open(argvfile, "w", encoding="utf-8") as fh:
        json.dump(sys.argv, fh)

if "--version" in sys.argv:
    sys.stdout.write("trivy version 0.0.0-fake\n")
    sys.stdout.flush()
    sys.exit(0)

pid = os.getpid()
if pidfile:
    with open(pidfile, "w", encoding="utf-8") as fh:
        fh.write(str(pid))
if logfile:
    with open(logfile, "a", encoding="utf-8") as fh:
        fh.write("START %d %d\n" % (time.monotonic_ns(), pid))
if readyfile:
    with open(readyfile, "w", encoding="utf-8") as fh:
        fh.write("ready")
        fh.flush()

deadline = time.monotonic() + sleep_s
while time.monotonic() < deadline:
    time.sleep(0.02)

if logfile:
    with open(logfile, "a", encoding="utf-8") as fh:
        fh.write("END %d %d\n" % (time.monotonic_ns(), pid))

sys.stdout.write(json.dumps({"Results": []}))
sys.stdout.flush()
'''


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _wait_for(predicate, timeout=20.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def _wait_file(path, timeout=20.0):
    return _wait_for(lambda: Path(path).exists() and Path(path).stat().st_size > 0, timeout)


def _pid_alive(pid):
    """Cross-platform liveness check for a PID this test spawned."""
    if os.name == "nt":
        try:
            out = subprocess.run(
                ["tasklist", "/FI", f"PID eq {int(pid)}", "/NH"],
                capture_output=True, text=True, timeout=10,
            ).stdout
        except Exception:
            return True  # uncertain; never fail the probe itself
        return str(int(pid)) in out
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False


def install_fake_trivy(bin_dir, tmp_path, monkeypatch, **fake_env):
    """Create a fake ``trivy`` on PATH and point fake behaviour env at it."""
    bin_dir = Path(bin_dir)
    bin_dir.mkdir(parents=True, exist_ok=True)
    worker = Path(tmp_path) / "fake_trivy_worker.py"
    worker.write_text(WORKER_SOURCE, encoding="utf-8")

    if os.name == "nt":
        # CreateProcess does not resolve PATHEXT for a bare name, but the
        # scanner resolves through shutil.which first, which finds trivy.cmd.
        launcher = bin_dir / "trivy.cmd"
        launcher.write_text(
            f'@echo off\r\n"{sys.executable}" "{worker}" %*\r\n',
            encoding="utf-8",
        )
    else:
        launcher = bin_dir / "trivy"
        launcher.write_text(f"#!{sys.executable}\n" + WORKER_SOURCE, encoding="utf-8")
        mode = launcher.stat().st_mode
        launcher.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    monkeypatch.setenv(
        "PATH", str(bin_dir) + os.pathsep + os.environ.get("PATH", "")
    )
    for key, value in fake_env.items():
        monkeypatch.setenv(key, str(value))
    return launcher


def make_run_dir(tmp_path, name):
    run_dir = Path(tmp_path) / name
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def run_scanner_in_thread(scanner, url="http://registry.example:5000",
                          repo="demo/app", tag="v1", cancel_event=None):
    """Run scanner.scan_image on a thread; return (thread, box)."""
    box = {}

    def _target():
        try:
            box["result"] = scanner.scan_image(url, repo, tag, cancel_event)
        except Exception as exc:  # surfaced as a test failure
            box["exception"] = exc

    thread = threading.Thread(target=_target, name="test-scan", daemon=True)
    thread.start()
    return thread, box


def parse_intervals(log_path):
    """Parse START/END lines into a list of (start_ns, end_ns, pid)."""
    starts = {}
    intervals = []
    if not Path(log_path).exists():
        return intervals
    for line in Path(log_path).read_text(encoding="utf-8").splitlines():
        match = re.match(r"(START|END)\s+(\d+)\s+(\d+)", line)
        if not match:
            continue
        kind, ts, pid = match.group(1), int(match.group(2)), int(match.group(3))
        if kind == "START":
            starts[pid] = ts
        elif pid in starts:
            intervals.append((starts.pop(pid), ts, pid))
    return sorted(intervals)


def acquire_lock_now(timeout=10):
    from app.scanners.trivy import _acquire_trivy_lock, _release_trivy_lock
    fd = _acquire_trivy_lock(timeout=timeout)
    assert fd is not None
    _release_trivy_lock(fd)


def _registry_config(scanner_url=""):
    return {
        "name": "r",
        "api": "http://registry.example:5000",
        "vulnerabilityScan": {
            "enabled": True, "scanner": "trivy", "scannerUrl": scanner_url,
        },
    }


# ---------------------------------------------------------------------------
# Cancellation: running scan
# ---------------------------------------------------------------------------


def test_cancel_kills_trivy_child_and_lock_is_immediately_reusable(
    isolated_data_dir, tmp_path, monkeypatch
):
    from app.scanners.trivy import TrivyScanner, _acquire_trivy_lock, _release_trivy_lock

    run_dir = make_run_dir(tmp_path, "cancel-run")
    pidfile = run_dir / "fake.pid"
    readyfile = run_dir / "ready"
    install_fake_trivy(
        tmp_path / "fakebin-cancel", tmp_path, monkeypatch,
        FAKE_TRIVY_PIDFILE=pidfile,
        FAKE_TRIVY_READYFILE=readyfile,
        FAKE_TRIVY_SLEEP=60,
    )

    scanner = TrivyScanner("builtin", timeout=30)
    cancel_event = threading.Event()
    thread, box = run_scanner_in_thread(scanner, cancel_event=cancel_event)

    assert _wait_file(readyfile, timeout=20), "fake Trivy never became ready"
    fake_pid = int(pidfile.read_text(encoding="utf-8").strip())
    assert _pid_alive(fake_pid), "fake Trivy should be running before cancel"

    cancel_event.set()
    thread.join(timeout=20)
    assert not thread.is_alive(), "scan thread did not finish after cancellation"
    assert "exception" not in box, box.get("exception")

    result = box.get("result")
    assert result is not None, box
    assert result["status"] == "cancelled", result
    assert result["cancelled"] is True
    assert "cancel" in result["error"].lower()

    # The actual Trivy worker process must be gone (tree kill on Windows too).
    assert _wait_for(lambda: not _pid_alive(fake_pid), timeout=10), (
        "Trivy child process survived cancellation"
    )

    # The cache lock is released and can be acquired by the next scan.
    fd = _acquire_trivy_lock(timeout=10)
    assert fd is not None
    _release_trivy_lock(fd)


def test_cancel_while_waiting_for_lock_returns_cancelled(
    isolated_data_dir, tmp_path, monkeypatch
):
    """A cancel arriving while queued on the lock must abort, not deadlock."""
    from app.scanners.trivy import TrivyScanner, _acquire_trivy_lock, _release_trivy_lock

    # Hold the lock from the test thread (simulates another scan in progress).
    holder_fd = _acquire_trivy_lock(timeout=5)
    try:
        scanner = TrivyScanner("builtin", timeout=10)
        cancel_event = threading.Event()
        thread, box = run_scanner_in_thread(scanner, cancel_event=cancel_event)

        # Give the worker time to park in the cancel-aware lock wait.
        time.sleep(0.6)
        assert thread.is_alive(), "scan should be blocked waiting for the lock"

        cancel_event.set()
        thread.join(timeout=10)
        assert not thread.is_alive(), "lock-waiting scan did not unwind on cancel"
        assert box["result"]["status"] == "cancelled", box.get("result")
    finally:
        _release_trivy_lock(holder_fd)

    # After the holder releases, acquisition works again.
    acquire_lock_now()


# ---------------------------------------------------------------------------
# Timeout
# ---------------------------------------------------------------------------


def test_timeout_kills_trivy_child_and_returns_timeout_status(
    isolated_data_dir, tmp_path, monkeypatch
):
    from app.scanners.trivy import TrivyScanner, _acquire_trivy_lock, _release_trivy_lock

    run_dir = make_run_dir(tmp_path, "timeout-run")
    pidfile = run_dir / "fake.pid"
    readyfile = run_dir / "ready"
    install_fake_trivy(
        tmp_path / "fakebin-timeout", tmp_path, monkeypatch,
        FAKE_TRIVY_PIDFILE=pidfile,
        FAKE_TRIVY_READYFILE=readyfile,
        FAKE_TRIVY_SLEEP=60,
    )

    scanner = TrivyScanner("builtin", timeout=1)
    started = time.monotonic()
    result = scanner.scan_image("http://registry.example:5000", "demo/app", "v1")
    elapsed = time.monotonic() - started

    assert result["status"] == "timeout", result
    assert result["timeout"] is True
    assert "timed out" in result["error"].lower()
    # The deadline is 1s plus kill/join overhead; it must not wait for the
    # fake's 60s sleep.
    assert elapsed < 20, f"timeout handling took {elapsed:.1f}s"

    fake_pid = int(pidfile.read_text(encoding="utf-8").strip())
    assert _wait_for(lambda: not _pid_alive(fake_pid), timeout=10), (
        "Trivy child process survived timeout"
    )

    fd = _acquire_trivy_lock(timeout=10)
    assert fd is not None
    _release_trivy_lock(fd)


# ---------------------------------------------------------------------------
# Remote mode: no local lock
# ---------------------------------------------------------------------------


def test_remote_trivy_mode_passes_server_and_never_touches_local_lock(
    isolated_data_dir, tmp_path, monkeypatch
):
    from app.scanners import trivy as trivy_module
    from app.scanners.trivy import TrivyScanner

    lock_path = Path(trivy_module.trivy_lock_file())
    assert not lock_path.exists(), "precondition: no lock file yet"

    argvfile = make_run_dir(tmp_path, "remote-run") / "argv.json"
    install_fake_trivy(
        tmp_path / "fakebin-remote", tmp_path, monkeypatch,
        FAKE_TRIVY_SLEEP=0.2,
        FAKE_TRIVY_ARGVFILE=argvfile,
    )

    scanner = TrivyScanner("http://trivy-server:8080", timeout=10)
    result = scanner.scan_image("http://registry.example:5000", "demo/app", "v1")

    assert "error" not in result, result
    assert result["scanner"] == "trivy"
    assert result["total"] == 0

    # The remote server is passed to the CLI...
    argv = json.loads(argvfile.read_text(encoding="utf-8"))
    assert "--server" in argv
    assert argv[argv.index("--server") + 1] == "http://trivy-server:8080"
    # ...and the local cache lock file was never created.
    assert not lock_path.exists(), "remote Trivy mode must not touch the local lock"


def test_remote_mode_cancel_also_terminates_child(
    isolated_data_dir, tmp_path, monkeypatch
):
    """The cancel signal is honoured in remote mode too (no lock involved)."""
    from app.scanners.trivy import TrivyScanner

    run_dir = make_run_dir(tmp_path, "remote-cancel")
    pidfile = run_dir / "remote.pid"
    readyfile = run_dir / "remote-ready"
    install_fake_trivy(
        tmp_path / "fakebin-remote-cancel", tmp_path, monkeypatch,
        FAKE_TRIVY_PIDFILE=pidfile,
        FAKE_TRIVY_READYFILE=readyfile,
        FAKE_TRIVY_SLEEP=60,
    )

    scanner = TrivyScanner("http://trivy-server:8080", timeout=30)
    event = threading.Event()
    thread, box = run_scanner_in_thread(scanner, cancel_event=event)

    assert _wait_file(readyfile, timeout=20)
    fake_pid = int(pidfile.read_text(encoding="utf-8").strip())
    event.set()
    thread.join(timeout=20)
    assert not thread.is_alive()
    assert box["result"]["status"] == "cancelled", box.get("result")
    assert _wait_for(lambda: not _pid_alive(fake_pid), timeout=10)


# ---------------------------------------------------------------------------
# Concurrency: two scans serialize on the one lock
# ---------------------------------------------------------------------------


def test_two_concurrent_scans_run_serially_and_lock_is_reusable(
    isolated_data_dir, tmp_path, monkeypatch
):
    from app.scanners.trivy import TrivyScanner

    logfile = tmp_path / "intervals.log"
    install_fake_trivy(
        tmp_path / "fakebin-concurrent", tmp_path, monkeypatch,
        FAKE_TRIVY_LOG=logfile,
        FAKE_TRIVY_SLEEP=0.8,
    )

    scanner = TrivyScanner("builtin", timeout=30)
    results = {}
    errors = []

    def scan(name):
        try:
            results[name] = scanner.scan_image(
                "http://registry.example:5000", "demo/app", "v1"
            )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=scan, args=(f"job-{i}",), daemon=True)
               for i in range(2)]
    started_at = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=40)

    assert not any(t.is_alive() for t in threads), "a concurrent scan hung"
    assert not errors, errors
    assert len(results) == 2
    for name, result in results.items():
        assert "error" not in result, (name, result)
        assert result["total"] == 0

    intervals = parse_intervals(logfile)
    assert len(intervals) == 2, f"expected two recorded runs, got {intervals}"
    intervals.sort(key=lambda item: item[0])
    (start_a, end_a, pid_a), (start_b, end_b, pid_b) = intervals
    assert pid_a != pid_b, "the two scans must be separate Trivy processes"
    # The second process must not start until the first has fully ended: the
    # file lock serializes the local Trivy invocations.
    assert start_b >= end_a, f"concurrent Trivy runs overlapped: {intervals}"

    # Serial execution of two ~0.8s fakes takes at least ~1.6s; a parallel
    # pair would finish in ~0.8s (plus startup).
    assert time.monotonic() - started_at >= 1.4

    # The lock can be acquired again after both scans (normal path).
    acquire_lock_now()


# ---------------------------------------------------------------------------
# Lock recovery on exception and hard process death
# ---------------------------------------------------------------------------


def test_lock_is_released_after_scan_exception_and_reacquirable(
    isolated_data_dir, tmp_path, monkeypatch
):
    """A scan whose Trivy binary is missing fails through the lock context,
    which must still release the fd so the next scan can acquire it."""
    from app.scanners.trivy import TrivyScanner

    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("PATH", str(empty_bin))

    scanner = TrivyScanner("builtin", timeout=5)
    result = scanner.scan_image("http://registry.example:5000", "demo/app", "v1")

    assert result.get("permanent") is True, result
    assert "not available" in result["error"]

    # Exception path released the lock.
    acquire_lock_now()


def test_lock_is_reclaimed_after_holder_process_dies_abnormally(
    isolated_data_dir, tmp_path
):
    """OS-level guarantee: a hard process exit (no unlock/close/finally)
    releases the flock/byte lock, so a crashed scan cannot block later scans."""
    from app.scanners.trivy import _acquire_trivy_lock, _release_trivy_lock

    child_code = (
        "import os, sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        f"os.environ['DATA_DIR'] = {str(tmp_path)!r}\n"
        "from app.scanners.trivy import _acquire_trivy_lock\n"
        "fd = _acquire_trivy_lock(timeout=10)\n"
        "print('LOCKED', flush=True)\n"
        "os._exit(1)\n"  # hard exit: no finally, no unlock, no close
    )
    proc = subprocess.Popen(
        [sys.executable, "-I", "-c", child_code],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        first_line = proc.stdout.readline()
        assert "LOCKED" in first_line, (
            f"child did not acquire lock: {first_line!r} "
            f"stderr={proc.stderr.read()[-500:]}"
        )
        proc.wait(timeout=20)
        assert proc.returncode != 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)

    # The parent (this test process) must be able to take the same lock now.
    fd = _acquire_trivy_lock(timeout=10)
    assert fd is not None
    _release_trivy_lock(fd)


# ---------------------------------------------------------------------------
# HTTP wiring: cancel through the API, job state and cache exclusion
# ---------------------------------------------------------------------------


def _wait_job_status(client, scan_id, terminal, timeout=30.0):
    final = {}

    def _done():
        response = client.get(f"/api/scan-status/{scan_id}")
        if response.status_code != 200:
            return False
        data = response.json()
        final.update(data)
        return data.get("status") in terminal

    assert _wait_for(_done, timeout=timeout), f"job did not reach {terminal}: {final}"
    return final


def test_api_cancel_job_is_cancelled_and_writes_no_cache(
    isolated_data_dir, tmp_path, monkeypatch
):
    from fastapi.testclient import TestClient

    from app import create_app
    from app.config import Config
    from app.data_store import scan_results
    from app.scan_control import scan_cancellations
    from app.scanners.trivy import _acquire_trivy_lock, _release_trivy_lock

    run_dir = make_run_dir(tmp_path, "api-cancel-run")
    pidfile = run_dir / "api_fake.pid"
    readyfile = run_dir / "api_ready"
    install_fake_trivy(
        tmp_path / "fakebin-api-cancel", tmp_path, monkeypatch,
        FAKE_TRIVY_PIDFILE=pidfile,
        FAKE_TRIVY_READYFILE=readyfile,
        FAKE_TRIVY_SLEEP=60,
    )

    monkeypatch.setattr(Config, "REGISTRIES", [_registry_config()])
    scan_results.clear()

    client = TestClient(create_app())

    response = client.get("/api/scan/r/demo/app/v1")
    assert response.status_code == 200, response.text
    scan_id = response.json()["scanId"]
    assert scan_id

    assert _wait_file(readyfile, timeout=20), "fake Trivy never started via API job"
    fake_pid = int(pidfile.read_text(encoding="utf-8").strip())
    assert _pid_alive(fake_pid)

    cancel_response = client.post(f"/api/scan/{scan_id}/cancel")
    assert cancel_response.status_code == 200, cancel_response.text
    cancel_body = cancel_response.json()
    assert cancel_body["cancelRequested"] is True
    assert cancel_body["status"] == "cancelling"

    job = _wait_job_status(
        client, scan_id, {"cancelled", "timeout", "failed", "completed"}
    )
    assert job["status"] == "cancelled", job
    assert job["cancelable"] is False
    assert "cancel" in (job.get("error") or "").lower()

    # Child terminated by the worker's scanner path.
    assert _wait_for(lambda: not _pid_alive(fake_pid), timeout=10), (
        "API-cancelled Trivy child survived"
    )

    # No vulnerability cache record -- neither the per-image JSON file nor the
    # in-memory results map. The job record itself (job store) is expected.
    assert not (Path(Config.DATA_DIR) / "demo_app_v1.json").exists()
    assert "demo/app:v1" not in scan_results.get("r", {})

    job_file = Path(Config.DATA_DIR) / "scan_jobs" / f"{scan_id}.json"
    assert job_file.exists()
    assert json.loads(job_file.read_text(encoding="utf-8"))["status"] == "cancelled"

    # Token cleaned up (worker finally block), marker file removed, lock reusable.
    assert _wait_for(lambda: scan_cancellations.get(scan_id) is None, timeout=5)
    from app.scan_control import cancel_marker_path
    assert _wait_for(lambda: not Path(cancel_marker_path(scan_id)).exists(), timeout=5)
    fd = _acquire_trivy_lock(timeout=10)
    _release_trivy_lock(fd)


def test_api_timeout_job_is_timeout_and_writes_no_cache(
    isolated_data_dir, tmp_path, monkeypatch
):
    """End-to-end timeout through the API worker with a 1s scanner deadline."""
    from fastapi.testclient import TestClient

    from app import create_app
    from app.config import Config
    from app.data_store import scan_results

    run_dir = make_run_dir(tmp_path, "api-timeout-run")
    pidfile = run_dir / "api_timeout.pid"
    readyfile = run_dir / "api_timeout_ready"
    install_fake_trivy(
        tmp_path / "fakebin-api-timeout", tmp_path, monkeypatch,
        FAKE_TRIVY_PIDFILE=pidfile,
        FAKE_TRIVY_READYFILE=readyfile,
        FAKE_TRIVY_SLEEP=60,
    )

    monkeypatch.setattr(Config, "REGISTRIES", [_registry_config()])
    monkeypatch.setattr(Config, "SCAN_TIMEOUT", 1)
    scan_results.clear()

    client = TestClient(create_app())
    started = time.monotonic()
    response = client.get("/api/scan/r/demo/app/v1")
    assert response.status_code == 200, response.text
    scan_id = response.json()["scanId"]

    job = _wait_job_status(client, scan_id, {"timeout", "failed", "completed", "cancelled"})
    elapsed = time.monotonic() - started
    assert job["status"] == "timeout", job
    assert "timed out" in (job.get("error") or "").lower()
    assert elapsed < 30, f"API timeout took {elapsed:.1f}s"

    fake_pid = int(pidfile.read_text(encoding="utf-8").strip())
    assert _wait_for(lambda: not _pid_alive(fake_pid), timeout=10), (
        "API-timed-out Trivy child survived"
    )
    assert not (Path(Config.DATA_DIR) / "demo_app_v1.json").exists()
    assert "demo/app:v1" not in scan_results.get("r", {})


def test_cancel_unknown_job_returns_404_on_both_paths(isolated_data_dir):
    from fastapi.testclient import TestClient
    from app import create_app

    client = TestClient(create_app())
    assert client.post("/api/scan/does-not-exist/cancel").status_code == 404
    assert client.post("/api/scan-cancel/does-not-exist").status_code == 404


def test_cancel_after_completion_reports_terminal_status(isolated_data_dir):
    from fastapi.testclient import TestClient
    from app import create_app
    from app.data_store import create_scan_job, update_scan_job

    job_id = create_scan_job("r", "demo/app", "v1")
    update_scan_job(job_id, status="completed", result={"total": 0})

    client = TestClient(create_app())
    response = client.post(f"/api/scan/{job_id}/cancel")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["cancelRequested"] is False


# ---------------------------------------------------------------------------
# Worker-level state mapping (fast, deterministic, no subprocess)
# ---------------------------------------------------------------------------


class _JobScanner:
    def __init__(self, results=None):
        self._results = list(results) if results else None
        self.calls = []

    def health_check(self):
        return True

    def scan_image(self, *args):
        self.calls.append(args)
        if self._results is None:
            return {"scanner": "trivy", "summary": {}, "total": 0, "details": [], "layers": []}
        return self._results.pop(0) if len(self._results) > 1 else self._results[0]


def _patch_job_sink(monkeypatch):
    updates = []
    stored = []

    def _update(job_id, status=None, result=None, error=None):
        updates.append({"status": status, "result": result, "error": error})
        return True

    monkeypatch.setattr("app.routes.update_scan_job", _update)
    monkeypatch.setattr("app.routes.store_scan_results", lambda *args, **kwargs: stored.append(args))
    return updates, stored


def test_run_job_with_preset_cancel_marks_cancelled_and_skips_scanner(monkeypatch, isolated_data_dir):
    from app import routes

    updates, stored = _patch_job_sink(monkeypatch)
    scanner = _JobScanner()
    monkeypatch.setattr("app.scanners.factory.get_scanner", lambda t, u: scanner)

    event = threading.Event()
    event.set()
    routes._run_scan_job("job-preset-cancel", _registry_config(), "demo/app", "v1", event)

    assert updates[-1]["status"] == "cancelled"
    assert scanner.calls == []
    assert stored == []


def test_run_job_maps_cancelled_scanner_result_without_retry_or_cache(monkeypatch, isolated_data_dir):
    from app import routes

    updates, stored = _patch_job_sink(monkeypatch)
    scanner = _JobScanner(results=[
        {"error": "Scan cancelled by user", "status": "cancelled", "cancelled": True}
    ])
    monkeypatch.setattr("app.scanners.factory.get_scanner", lambda t, u: scanner)
    monkeypatch.setattr(routes, "SCAN_RETRIES", 3)
    monkeypatch.setattr(routes.time, "sleep", lambda seconds: None)

    routes._run_scan_job("job-scanner-cancel", _registry_config(), "demo/app", "v1", None)

    assert updates[-1]["status"] == "cancelled"
    assert len(scanner.calls) == 1, "cancellation must not be retried"
    assert stored == []


def test_run_job_maps_timeout_scanner_result_without_retry_or_cache(monkeypatch, isolated_data_dir):
    from app import routes

    updates, stored = _patch_job_sink(monkeypatch)
    scanner = _JobScanner(results=[
        {"error": "Scan timed out after 2 seconds", "status": "timeout", "timeout": True,
         "permanent": False}
    ])
    monkeypatch.setattr("app.scanners.factory.get_scanner", lambda t, u: scanner)
    monkeypatch.setattr(routes, "SCAN_RETRIES", 3)
    monkeypatch.setattr(routes.time, "sleep", lambda seconds: None)

    routes._run_scan_job("job-scanner-timeout", _registry_config(), "demo/app", "v1", None)

    assert updates[-1]["status"] == "timeout"
    assert len(scanner.calls) == 1, "timeout must terminate the job instead of retrying"
    assert stored == []


def test_scan_status_exposes_distinct_terminal_statuses(isolated_data_dir):
    """The status payload is what the frontend branches on."""
    from fastapi.testclient import TestClient
    from app import create_app
    from app.data_store import create_scan_job, update_scan_job

    for status in ("cancelled", "timeout"):
        job_id = create_scan_job(f"job-{status}", "demo/app", "v1")
        update_scan_job(job_id, status=status, error=f"synthetic {status}")
        client = TestClient(create_app())
        data = client.get(f"/api/scan-status/{job_id}").json()
        assert data["status"] == status
        assert data["cancelable"] is False
        assert data["error"]


def test_build_trivy_command_aligns_cli_timeout_with_deadline():
    from app.scanners.trivy import _build_trivy_command

    cmd = _build_trivy_command("registry.example/demo/app:v1", None, None, 42)
    assert "--timeout" in cmd
    assert cmd[cmd.index("--timeout") + 1] == "42s"
    assert cmd[-1] == "registry.example/demo/app:v1"

    remote = _build_trivy_command("img", "http://trivy:8080", "/cache", 300)
    assert remote[remote.index("--server") + 1] == "http://trivy:8080"
    assert remote[remote.index("--cache-dir") + 1] == "/cache"


# ---------------------------------------------------------------------------
# Cross-process cancellation marker (multiple uvicorn workers)
# ---------------------------------------------------------------------------


def test_file_cancel_token_observes_a_marker_written_by_another_process(
    isolated_data_dir,
):
    """A cancel served by another worker only has the marker file to signal
    the owning worker's token."""
    from app.scan_control import (
        ScanCancelRegistry, FileCancelToken, cancel_marker_path,
        write_cancel_marker, remove_cancel_marker,
    )

    registry = ScanCancelRegistry()
    token = registry.register("job-cross-proc")
    assert isinstance(token, FileCancelToken)
    assert token.is_set() is False
    assert token.wait(0.2) is False  # no signal yet

    # The registry fallback writes a marker for a job with no local token
    # (the cancel endpoint running in a different uvicorn worker).
    assert registry.request_cancel("job-unknown-to-this-process") is True
    # That marker belongs to another job id; this token is untouched.
    assert token.is_set() is False

    write_cancel_marker("job-cross-proc")
    assert token.is_set() is True
    assert token.wait(1.0) is True

    # request_cancel on a registered token signals event + marker.
    token2 = registry.register("job-local")
    assert registry.request_cancel("job-local") is True
    assert token2.is_set() is True
    assert Path(cancel_marker_path("job-local")).exists()

    # unregister drops the token and removes the marker.
    registry.unregister("job-cross-proc")
    assert registry.get("job-cross-proc") is None
    assert not Path(cancel_marker_path("job-cross-proc")).exists()
    remove_cancel_marker("job-local")


def test_scanner_cancels_when_cross_process_marker_appears(
    isolated_data_dir, tmp_path, monkeypatch
):
    """End-to-end cross-worker cancel: the scanner polls the token's marker
    file, kills the Trivy tree and releases the lock."""
    from app.scanners.trivy import TrivyScanner, _acquire_trivy_lock, _release_trivy_lock
    from app.scan_control import FileCancelToken, cancel_marker_path

    run_dir = make_run_dir(tmp_path, "marker-cancel-run")
    pidfile = run_dir / "marker_fake.pid"
    readyfile = run_dir / "marker_ready"
    install_fake_trivy(
        tmp_path / "fakebin-marker-cancel", tmp_path, monkeypatch,
        FAKE_TRIVY_PIDFILE=pidfile,
        FAKE_TRIVY_READYFILE=readyfile,
        FAKE_TRIVY_SLEEP=60,
    )

    token = FileCancelToken("job-marker-cancel")
    scanner = TrivyScanner("builtin", timeout=30)
    thread, box = run_scanner_in_thread(scanner, cancel_event=token)

    assert _wait_file(readyfile, timeout=20)
    fake_pid = int(pidfile.read_text(encoding="utf-8").strip())
    assert _pid_alive(fake_pid)

    # Foreign worker delivers cancellation purely via the marker file.
    marker = Path(cancel_marker_path("job-marker-cancel"))
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("cancel requested\n")

    thread.join(timeout=20)
    assert not thread.is_alive(), "scan did not unwind after marker cancel"
    assert box["result"]["status"] == "cancelled", box.get("result")
    assert _wait_for(lambda: not _pid_alive(fake_pid), timeout=10)

    fd = _acquire_trivy_lock(timeout=10)
    _release_trivy_lock(fd)
