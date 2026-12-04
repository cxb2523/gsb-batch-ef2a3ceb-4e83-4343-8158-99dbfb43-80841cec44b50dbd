from abc import ABC, abstractmethod

class VulnerabilityScanner(ABC):
    """Base class for vulnerability scanners"""

    def __init__(self, scanner_url, timeout=300):
        self.scanner_url = scanner_url
        self.timeout = timeout

    @abstractmethod
    def scan_image(self, registry_url, repository, tag, cancel_event=None):
        """Scan an image and return vulnerability report.

        ``cancel_event`` is an optional ``threading.Event``-like object with
        an ``is_set()`` method. When it is set while a scan is in flight the
        scanner must terminate any child process it started, release any
        lock it holds, and return a result mapping carrying
        ``{"status": "cancelled", "cancelled": True, "error": ...}`` rather
        than raising. A wall-clock timeout must likewise terminate the child
        and return ``{"status": "timeout", "timeout": True, ...}``.
        Implementations that only call a remote HTTP API may ignore the
        signal.
        """
        pass

    @abstractmethod
    def get_report(self, scan_id):
        """Get scan report by ID"""
        pass

    @abstractmethod
    def health_check(self):
        """Check if scanner is available"""
        pass
