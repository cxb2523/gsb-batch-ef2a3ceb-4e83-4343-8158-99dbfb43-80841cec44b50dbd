"""Cooperative cancellation control for background scan jobs.

Scan jobs run on the bounded :data:`app.routes.scan_executor` thread pool and
the actual Trivy CLI is a child process of a worker thread. Python cannot
force-kill a running thread, so cancellation is cooperative and signalled
through an event-like token that the scanner watches while:

* waiting for the cross-process Trivy cache lock, and
* polling the running Trivy child (with a wall-clock timeout deadline).

When the token is signalled the scanner terminates the Trivy process tree,
releases the cache lock and returns a ``cancelled`` result; the route worker
records the job as ``cancelled`` and never writes a vulnerability result
cache.

Two signal channels are combined so cancellation works in the real deployment
topology (``uvicorn --workers N``, each process with its own scan pool):

* an in-process :class:`threading.Event` for the worker that owns the job
  (immediate wakeups);
* a marker file under ``DATA_DIR/scan_cancel/<job_id>.cancel`` that any worker
  handling the cancel HTTP request can write and the owning worker polls.

The file lock itself is OS-managed and is released by the kernel when the
holding process exits for any reason (crash, kill), so a dead worker can
never leave a lock behind.
"""

import os
import time
import threading
import contextlib

from .config import Config


# Terminal job statuses reported through ``/api/scan-status``.
JOB_QUEUED = "queued"
JOB_IN_PROGRESS = "in_progress"
JOB_CANCELLING = "cancelling"
JOB_CANCELLED = "cancelled"
JOB_TIMEOUT = "timeout"
JOB_COMPLETED = "completed"
JOB_FAILED = "failed"

TERMINAL_JOB_STATUSES = frozenset(
    {JOB_CANCELLED, JOB_TIMEOUT, JOB_COMPLETED, JOB_FAILED}
)

# Scanner result markers. The scanner keeps returning plain dicts (the
# existing contract with ``_run_scan_job``); these keys let the worker map the
# two non-success lifecycle outcomes without parsing error strings.
RESULT_CANCELLED = "cancelled"
RESULT_TIMEOUT = "timeout"

CANCEL_DIRNAME = "scan_cancel"
_MARKER_POLL_SLICE = 0.1


def cancel_marker_path(job_id):
    """Path of the cross-process cancellation marker for ``job_id``."""
    return os.path.join(Config.DATA_DIR, CANCEL_DIRNAME, f"{job_id}.cancel")


def write_cancel_marker(job_id):
    """Create the cancellation marker file for ``job_id``. Best effort."""
    path = cancel_marker_path(job_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("cancel requested\n")
    return path


def remove_cancel_marker(job_id):
    """Remove the cancellation marker (if any). Never raises."""
    with contextlib.suppress(OSError):
        os.remove(cancel_marker_path(job_id))


class FileCancelToken:
    """Event-like cancellation token with a cross-process marker channel.

    Implements the small surface (``set``/``is_set``/``wait``) that
    :mod:`app.scanners.trivy` and the route worker rely on, so a plain
    :class:`threading.Event` remains an equally valid signal in tests.
    """

    def __init__(self, job_id):
        self.job_id = job_id
        self._event = threading.Event()

    def set(self):
        """Signal cancellation in-process and persist the marker for peers."""
        self._event.set()
        try:
            write_cancel_marker(self.job_id)
        except OSError:
            # The in-process event is enough for the owning worker; the marker
            # is only a cross-process convenience.
            pass

    def is_set(self):
        if self._event.is_set():
            return True
        # Cross-process signal: a cancel request served by another uvicorn
        # worker (or an external operator) left the marker file.
        return os.path.exists(cancel_marker_path(self.job_id))

    def wait(self, timeout=None):
        """Wait until cancelled or ``timeout`` seconds elapse.

        Returns ``True`` if cancellation was observed, ``False`` on timeout.
        The marker is polled in short slices so a cross-process cancel is
        observed promptly even though the local :class:`Event` is unset.
        """
        if timeout is None:
            while not self.is_set():
                self._event.wait(_MARKER_POLL_SLICE)
            return True

        deadline = time.monotonic() + float(timeout)
        while True:
            if self.is_set():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._event.wait(min(_MARKER_POLL_SLICE, remaining))

    def clear_marker(self):
        remove_cancel_marker(self.job_id)


class ScanCancelRegistry:
    """Maps scan job ids to their live cancellation tokens (this process)."""

    def __init__(self):
        self._events = {}
        self._guard = threading.Lock()

    def register(self, job_id):
        """Create the cancellation token for ``job_id`` and return it.

        Called *before* the job is submitted to the pool so a cancel request
        that races ahead of worker startup is still remembered.
        """
        token = FileCancelToken(job_id)
        with self._guard:
            self._events[job_id] = token
        return token

    def get(self, job_id):
        """Return the live token for ``job_id`` in this process or ``None``."""
        with self._guard:
            return self._events.get(job_id)

    def request_cancel(self, job_id):
        """Signal cancellation for ``job_id``.

        If the job's token lives in this process it is signalled directly;
        otherwise (the scan runs in another uvicorn worker) the marker file
        is written so the owning worker observes it. Returns ``True`` when a
        signal was delivered, ``False`` when the job is unknown everywhere.
        """
        token = self.get(job_id)
        if token is not None:
            token.set()
            return True
        try:
            write_cancel_marker(job_id)
            return True
        except OSError:
            return False

    def is_cancelled(self, job_id):
        token = self.get(job_id)
        return bool(token is not None and token.is_set())

    def unregister(self, job_id):
        """Drop the token and remove its marker once the job is terminal."""
        with self._guard:
            token = self._events.pop(job_id, None)
        if token is not None:
            token.clear_marker()
        else:
            remove_cancel_marker(job_id)


# Process-wide singleton shared by the scan endpoint, the cancel endpoint and
# the background worker within this worker process.
scan_cancellations = ScanCancelRegistry()
