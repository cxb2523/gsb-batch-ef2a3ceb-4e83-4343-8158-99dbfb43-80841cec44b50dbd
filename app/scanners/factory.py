from .trivy import TrivyScanner
from .clair import ClairScanner


def get_scanner(scanner_type, scanner_url, timeout=None):
    """Factory to create scanner instances.

    ``timeout`` defaults to ``Config.SCAN_TIMEOUT`` (the wall-clock limit for
    one scan invocation), so the scanner's subprocess deadline and the
    operator-configured budget share one value.
    """
    from ..config import Config

    if timeout is None:
        timeout = int(getattr(Config, "SCAN_TIMEOUT", 300) or 300)

    scanners = {"trivy": TrivyScanner, "clair": ClairScanner}

    scanner_class = scanners.get(scanner_type.lower())
    if not scanner_class:
        raise ValueError(f"Unknown scanner type: {scanner_type}")

    return scanner_class(scanner_url, timeout)
