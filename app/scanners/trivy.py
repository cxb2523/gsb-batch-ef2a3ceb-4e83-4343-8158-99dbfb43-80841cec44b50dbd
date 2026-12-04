import os
import errno
import json
import shutil
import signal
import logging
import threading
import subprocess
import contextlib
import time

import requests

from .base import VulnerabilityScanner
from ..config import Config

logger = logging.getLogger(__name__)

# Trivy's filesystem cache does not support concurrent scans from multiple
# processes (and, with SCAN_WORKERS > 1, multiple threads in one process). Use
# an advisory file lock so only one local Trivy invocation runs at a time
# across all uvicorn workers.
#
# The path is resolved per call rather than captured at import, so it follows
# DATA_DIR the same way every other persisted file does.
def trivy_lock_file():
    return os.path.join(Config.DATA_DIR, ".trivy_scan.lock")


# ---------------------------------------------------------------------------
# Cross-platform advisory file lock
#
# POSIX uses fcntl.flock; Windows uses msvcrt.locking on the first byte of the
# lock file. Both locks are bound to the open file description and are
# released by the operating system when the holding process exits for *any*
# reason -- normal return, an unhandled exception, a hard crash or
# kill/TerminateProcess -- so an abnormal scan can never leave a lock that
# blocks later scans. The lock *file* remains on disk, but its mere presence
# never blocks anyone: acquisition always re-takes the OS lock.
try:
    import fcntl
    _HAS_FCNTL = True
except ImportError:  # pragma: no cover - Windows
    _HAS_FCNTL = False

try:
    import msvcrt
    _HAS_MSVCRT = True
except ImportError:  # pragma: no cover - POSIX
    _HAS_MSVCRT = False


# Poll slice while waiting for the lock or watching the child. Short enough
# that cancellation/timeout are prompt; long enough not to spin CPU.
_POLL_INTERVAL = 0.1

# errno values that mean "the lock is held by someone else; retry shortly".
_CONTENTION_ERRNOS = {
    errno.EAGAIN,
    errno.EWOULDBLOCK,
    errno.EACCES,
    errno.EDEADLK,
    # Windows msvcrt surfaces a locked byte range as EACCES in practice;
    # EDEADLK is included for the blocking-lock case on either platform.
}


class ScanCancelled(Exception):
    """Raised internally when a scan is cancelled while queued for the lock."""


class _ManagedRun:
    """Outcome of a managed Trivy invocation.

    ``outcome`` is one of ``"completed"`` (the child exited on its own),
    ``"cancelled"`` (the cancel event was set and the process tree was
    killed) or ``"timeout"`` (the wall-clock deadline elapsed and the tree
    was killed). For ``"completed"``, returncode/stdout/stderr mirror a
    :class:`subprocess.CompletedProcess`.
    """

    __slots__ = ("returncode", "stdout", "stderr", "outcome")

    def __init__(self, returncode, stdout, stderr, outcome):
        self.returncode = returncode
        self.stdout = stdout or ""
        self.stderr = stderr or ""
        self.outcome = outcome

    @property
    def killed(self):
        return self.outcome != "completed"


def _try_acquire_lock_fd(lock_file):
    """Acquire the exclusive lock once, non-blocking.

    Returns the open fd on success (caller owns it and must pass it to
    :func:`_release_trivy_lock`); raises :class:`OSError` on contention.
    Returns ``None`` on a platform with no lock primitive (lock disabled).
    """
    if _HAS_FCNTL:
        fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError:
            os.close(fd)
            raise

    if _HAS_MSVCRT:
        fd = os.open(lock_file, os.O_CREAT | os.O_RDWR)
        try:
            # msvcrt.locking locks a byte range at the current file offset.
            # Ensure byte 0 exists (locking past EOF is unreliable) and lock
            # exactly that first byte.
            if os.fstat(fd).st_size < 1:
                os.write(fd, b"\x00")
                os.fsync(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return fd
        except OSError:
            os.close(fd)
            raise

    # No advisory-lock primitive on this platform: preserve the old no-op
    # behaviour rather than failing every scan.
    return None


def _acquire_trivy_lock(cancel_event=None, timeout=None):
    """Acquire the exclusive local Trivy cache lock.

    Polls a non-blocking acquisition until it succeeds. If ``cancel_event``
    is set while waiting, :class:`ScanCancelled` is raised and no lock is
    held. ``timeout`` optionally bounds the wait in seconds (raises
    :class:`TimeoutError`); the scan path itself does not bound lock queue
    time because a holder may legitimately be running a long scan whose own
    deadline governs it.
    """
    lock_file = trivy_lock_file()
    os.makedirs(os.path.dirname(lock_file), exist_ok=True)

    deadline = None if timeout is None else time.monotonic() + float(timeout)

    while True:
        try:
            return _try_acquire_lock_fd(lock_file)
        except OSError as exc:
            if exc.errno not in _CONTENTION_ERRNOS:
                raise
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled("Scan cancelled while waiting for the Trivy lock")
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for the Trivy cache lock: {lock_file}")

            if cancel_event is not None:
                # Event.wait returns immediately when the event is already
                # set, so cancellation is observed within one poll slice.
                if cancel_event.wait(_POLL_INTERVAL):
                    raise ScanCancelled("Scan cancelled while waiting for the Trivy lock")
            else:
                time.sleep(_POLL_INTERVAL)


def _release_trivy_lock(fd):
    """Release the lock and close its fd. Always closes a non-None fd."""
    if fd is None:
        return
    try:
        if _HAS_FCNTL:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        elif _HAS_MSVCRT:
            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


@contextlib.contextmanager
def trivy_cache_lock(cancel_event=None):
    """Hold the local Trivy cache lock for the duration of one scan.

    The release runs on every exit path -- success, scanner error,
    cancellation while running and timeout -- so a live worker never keeps
    the lock. If the whole process dies, the OS reclaims the lock anyway.
    """
    lock_fd = _acquire_trivy_lock(cancel_event=cancel_event)
    try:
        yield lock_fd
    finally:
        _release_trivy_lock(lock_fd)


# ---------------------------------------------------------------------------
# Subprocess lifecycle: run with a hard deadline and an external cancel signal
# ---------------------------------------------------------------------------

def _resolve_executable(cmd):
    """Resolve ``cmd[0]`` through PATH (honours PATHEXT on Windows).

    Returns the resolved path when found, otherwise the original token so the
    subsequent Popen raises the familiar :class:`FileNotFoundError` for a
    missing Trivy binary.
    """
    try:
        return shutil.which(cmd[0]) or cmd[0]
    except Exception:
        return cmd[0]


def _terminate_process_tree(proc):
    """Terminate the child and every process it spawned.

    A bare ``proc.kill()`` only kills the direct child. That matters for
    wrapper launches (a ``trivy.cmd`` batch file starts the real binary as a
    grandchild) and for anything Trivy itself spawns. Best effort: this must
    never mask the cancellation/timeout outcome. The PID belongs to the
    child this scan started.
    """
    pid = proc.pid
    if os.name == "nt":
        # /T walks the tree rooted at the PID we started; /F forces it.
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug(f"[TRIVY] taskkill tree termination failed for pid {pid}: {exc}")
        with contextlib.suppress(Exception):
            proc.kill()
    else:
        # The child is started in its own session/process group, so killing
        # the group reaps any descendants.
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            with contextlib.suppress(Exception):
                proc.kill()
        except Exception:
            with contextlib.suppress(Exception):
                proc.kill()


def _drain_pipe(stream, sink):
    """Read a pipe to EOF into ``sink``; runs on a daemon thread."""
    try:
        data = stream.read()
        if data:
            sink.append(data)
    except (ValueError, OSError):
        pass
    finally:
        with contextlib.suppress(Exception):
            stream.close()


def _run_managed_command(cmd, timeout, cancel_event=None):
    """Run ``cmd`` with a hard timeout and an external cancel signal.

    stdout/stderr are drained by background threads so a large JSON report
    can never fill the pipe buffer and deadlock the scan. On cancellation or
    timeout the entire process tree is killed and a :class:`_ManagedRun`
    describing the reason is returned. The caller owns the cache lock and
    releases it through :func:`trivy_cache_lock`.
    """
    timeout_seconds = float(timeout or 300)
    popen_kwargs = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name != "nt":
        # Own process group/session so the whole tree can be killed on abort.
        popen_kwargs["start_new_session"] = True

    executable = _resolve_executable(cmd)
    proc = subprocess.Popen([executable, *cmd[1:]], **popen_kwargs)

    stdout_parts = []
    stderr_parts = []
    stdout_thread = threading.Thread(
        target=_drain_pipe, args=(proc.stdout, stdout_parts), daemon=True,
        name="trivy-stdout-reader",
    )
    stderr_thread = threading.Thread(
        target=_drain_pipe, args=(proc.stderr, stderr_parts), daemon=True,
        name="trivy-stderr-reader",
    )
    stdout_thread.start()
    stderr_thread.start()

    deadline = time.monotonic() + timeout_seconds
    outcome = "completed"

    while proc.poll() is None:
        if cancel_event is not None and cancel_event.is_set():
            outcome = "cancelled"
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            outcome = "timeout"
            break
        time.sleep(min(_POLL_INTERVAL, max(0.0, remaining)))

    if outcome != "completed":
        logger.info(
            f"[TRIVY] Scan {outcome} for pid {proc.pid}; terminating process tree"
        )
        _terminate_process_tree(proc)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(Exception):
                proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)
        # Let the pipe readers observe EOF after the tree is gone.
        stdout_thread.join(timeout=5)
        stderr_thread.join(timeout=5)
        return _ManagedRun(
            proc.returncode if proc.returncode is not None else -9,
            "".join(stdout_parts),
            "".join(stderr_parts),
            outcome,
        )

    # The child exited normally; wait for the pipe readers to drain.
    stdout_thread.join(timeout=10)
    stderr_thread.join(timeout=10)
    return _ManagedRun(
        proc.returncode if proc.returncode is not None else 0,
        "".join(stdout_parts),
        "".join(stderr_parts),
        "completed",
    )


def _build_trivy_command(image_ref, remote_server, cache_dir, timeout):
    """Build the Trivy CLI argv (pure helper, kept testable)."""
    # --scanners vuln avoids the slower secret scanner and its stderr noise.
    # --quiet suppresses progress tables. The CLI's own --timeout is aligned
    # with the runner's hard deadline so Trivy's internal failures and our
    # process-tree kill agree on the budget.
    timeout_seconds = int(timeout or 300)
    cmd = [
        "trivy", "image",
        "--scanners", "vuln",
        "--format", "json",
        "--insecure",
        "--timeout", f"{timeout_seconds}s",
        "--quiet",
    ]

    # Only override Trivy's cache when the operator explicitly asked for it.
    # Passing Config's default unconditionally forced /root/.cache/trivy even
    # on a local (non-container) run, where that path is not writable -- which
    # broke scanning outside Docker.
    if cache_dir:
        cmd.extend(["--cache-dir", cache_dir])

    if remote_server:
        cmd.extend(["--server", remote_server])

    cmd.append(image_ref)
    return cmd


class TrivyScanner(VulnerabilityScanner):
    """Trivy vulnerability scanner integration"""

    def scan_image(self, registry_url, repository, tag, cancel_event=None):
        """Scan an image using the Trivy CLI.

        Returns a report dict on success or an ``{"error": ...}`` dict on
        failure. The two abort lifecycles are distinguishable to callers:

        * cancellation -> ``{"status": "cancelled", "cancelled": True, ...}``
        * timeout      -> ``{"status": "timeout", "timeout": True, ...}``

        In both cases the Trivy child process tree has been terminated and,
        for local mode, the cache lock released before the dict is returned.
        Remote Trivy mode never touches the local lock file.
        """
        try:
            registry_host = registry_url.replace('http://', '').replace('https://', '')
            image_ref = f"{registry_host}/{repository}:{tag}"

            # Detect remote Trivy server mode. The scanner_url comes from the
            # registry's vulnerabilityScan.scannerUrl config. "builtin" or
            # empty means run Trivy locally.
            remote_server = None
            if self.scanner_url and self.scanner_url not in ("builtin", ""):
                remote_server = self.scanner_url

            logger.debug(f"[TRIVY] Scanning image: {image_ref} (server={remote_server or 'local'})")

            cache_dir = os.getenv("TRIVY_CACHE_DIR")
            cmd = _build_trivy_command(
                image_ref, remote_server, cache_dir, self.timeout or 300
            )

            # Local Trivy CLI shares a filesystem cache and cannot run
            # concurrently. A remote Trivy server handles its own cache
            # locking (the CLI only talks to it over HTTP), so remote mode
            # skips the local lock entirely.
            if remote_server:
                run = _run_managed_command(cmd, self.timeout or 300, cancel_event)
            else:
                with trivy_cache_lock(cancel_event=cancel_event):
                    run = _run_managed_command(cmd, self.timeout or 300, cancel_event)

            if run.outcome == "cancelled":
                logger.info(f"[TRIVY] Scan cancelled for {image_ref}")
                return {
                    "error": "Scan cancelled by user",
                    "status": "cancelled",
                    "cancelled": True,
                    "permanent": False,
                }

            if run.outcome == "timeout":
                logger.error(
                    f"[TRIVY] Scan timed out after {int(self.timeout or 300)}s "
                    f"for {image_ref}; Trivy process tree terminated"
                )
                return {
                    "error": f"Scan timed out after {int(self.timeout or 300)} seconds",
                    "status": "timeout",
                    "timeout": True,
                    "permanent": False,
                }

            result = run
            logger.debug(f"[TRIVY] Exit code: {result.returncode}")

            # Some Trivy versions emit results to stdout even when the exit code
            # is non-zero (e.g. policy checks). Try to parse stdout first.
            if result.stdout:
                try:
                    report = json.loads(result.stdout)
                    if report.get("Results") is not None:
                        return self._parse_trivy_report(report)
                except json.JSONDecodeError:
                    pass

            if result.returncode == 0:
                if result.stdout:
                    try:
                        report = json.loads(result.stdout)
                        return self._parse_trivy_report(report)
                    except json.JSONDecodeError:
                        pass
                # Empty stdout with exit 0 means no vulnerabilities
                return self._parse_trivy_report({})

            error_msg = result.stderr.strip() if result.stderr else "No output"
            # Log the full stderr so the real failure is visible; truncate only
            # the string returned to the API caller to keep payloads small.
            logger.error(f"[TRIVY] Error (exit {result.returncode}): {error_msg}")
            public_msg = error_msg.split('\n')[-1].strip() if error_msg else "No output"
            if len(public_msg) > 200:
                public_msg = public_msg[:200] + "..."
            return {"error": f"Scan failed: {public_msg}"}
        except ScanCancelled:
            # Cancelled while queued for the lock: no child was started and
            # the lock context (if entered) has already released the fd.
            logger.info("[TRIVY] Scan cancelled while waiting for the cache lock")
            return {
                "error": "Scan cancelled by user",
                "status": "cancelled",
                "cancelled": True,
                "permanent": False,
            }
        except FileNotFoundError:
            # Permanent. Retrying cannot help, and the operator needs to know
            # which of the three supported setups to fix.
            logger.error("[TRIVY] the trivy executable was not found on PATH")
            return {
                "error": (
                    "The Trivy CLI is not available in this environment. Run the "
                    "container image (which bundles it), install the Trivy CLI, or "
                    "set vulnerabilityScan.scannerUrl to a remote Trivy server."
                ),
                "permanent": True,
            }
        except Exception as e:
            logger.error(f"[TRIVY] Exception: {str(e)}")
            return {"error": str(e)}

    def _parse_trivy_report(self, report):
        """Parse Trivy JSON report"""
        vulnerabilities = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        details = []
        layers = []

        for result in report.get("Results", []):
            target = result.get("Target", "")
            layer_vulns = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            layer_details = []

            for vuln in result.get("Vulnerabilities", []):
                severity = vuln.get("Severity", "UNKNOWN")
                vulnerabilities[severity] = vulnerabilities.get(severity, 0) + 1
                layer_vulns[severity] = layer_vulns.get(severity, 0) + 1

                layer_info = vuln.get("Layer", {})
                vuln_detail = {
                    "id": vuln.get("VulnerabilityID"),
                    "severity": severity,
                    "package": vuln.get("PkgName"),
                    "version": vuln.get("InstalledVersion"),
                    "fixedVersion": vuln.get("FixedVersion"),
                    "title": vuln.get("Title"),
                    "layer": layer_info.get("Digest", "")[:12] if layer_info else ""
                }
                details.append(vuln_detail)
                layer_details.append(vuln_detail)

            if layer_details:
                layers.append({
                    "target": target,
                    "digest": target.split(":")[-1][:12] if ":" in target else "",
                    "summary": layer_vulns,
                    "total": sum(layer_vulns.values()),
                    "vulnerabilities": layer_details
                })

        return {
            "scanner": "trivy",
            "summary": vulnerabilities,
            "total": sum(vulnerabilities.values()),
            "details": details,
            "layers": layers
        }

    def get_report(self, scan_id):
        return {"error": "Trivy doesn't support report retrieval"}

    def health_check(self):
        # Local builtin mode: just verify the trivy binary is callable.
        if not self.scanner_url or self.scanner_url == "builtin":
            try:
                trivy_bin = _resolve_executable(["trivy"])
                subprocess.run(
                    [trivy_bin, "--version"],
                    capture_output=True,
                    check=True,
                    timeout=10,
                )
                return True
            except Exception:
                return False

        # Remote server mode: hit the Trivy server /healthz endpoint.
        try:
            response = requests.get(f"{self.scanner_url}/healthz", timeout=5)
            return response.status_code == 200
        except Exception:
            return False
