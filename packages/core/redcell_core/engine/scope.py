"""In-scope validation and a destructive-command denylist, enforced in code at the
tool boundary so a hallucinated or injected target can't be scanned/exploited and
an obviously destructive command can't run. Pure and unit-testable."""

from __future__ import annotations

import ipaddress
import posixpath
import re
import shlex
from urllib.parse import urlparse

_MAX_V4 = 0xFFFFFFFF


def _as_ip(value: str):
    """Parse an IPv4/IPv6 address in any common encoding (dotted / integer /
    hex / octal, optionally bracketed) into an ip_address, or None."""
    v = (value or "").strip()
    if not v:
        return None
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    try:
        return ipaddress.ip_address(v)
    except ValueError:
        pass
    # decimal / hex / octal integer forms (e.g. 2130706433, 0x7f000001, 017700000001)
    try:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", v):
            n = int(v, 16)
        elif re.fullmatch(r"0[0-7]+", v):
            n = int(v, 8)
        elif re.fullmatch(r"\d+", v):
            n = int(v, 10)
        else:
            return None
    except ValueError:
        return None
    if 0 <= n <= _MAX_V4:
        return ipaddress.ip_address(n)
    return None


def _as_network(value: str):
    if "/" not in value:
        return None
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        pass
    # Encoded-IP CIDR entries, e.g. 0x0a000000/8 or 167772160/8.
    addr, _, prefix = value.partition("/")
    ip = _as_ip(addr)
    if ip is None or not prefix.isdigit() or not 0 <= int(prefix) <= (32 if ip.version == 4 else 128):
        return None
    try:
        return ipaddress.ip_network(f"{ip}/{int(prefix)}", strict=False)
    except ValueError:
        return None


def _strip_brackets(host: str) -> str:
    host = host.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def target_host(target: str) -> str:
    """Reduce a URL / host:port / host / IP to a bare lowercase host or IP."""
    t = (target or "").strip()
    if not t:
        return ""
    if "://" in t:
        try:
            parsed = urlparse(t)
        except ValueError:
            return ""
        t = _strip_brackets(parsed.hostname or "")
    else:
        t = t.split("/", 1)[0]
        if "@" in t:  # userinfo without a scheme, e.g. user@host
            t = t.rsplit("@", 1)[1]
        if t.startswith("[") and "]" in t:  # [ipv6] or [ipv6]:port
            inner, rest = t[1:].split("]", 1)
            if rest == "" or rest.startswith(":") or rest.startswith("/"):
                t = inner
        # host:port, but not a bare IPv6 literal (which _as_ip recognises)
        if ":" in t and _as_ip(t) is None and t.count(":") == 1:
            t = t.split(":", 1)[0]
    return _strip_brackets(t).lower().rstrip(".")


def _parse_scope_entry(entry: str):
    """Return (network, host, wildcard) for a single scope entry, with userinfo,
    brackets, ports, trailing dots and CIDR prefixes normalised away."""
    e = (entry or "").strip().lower()
    if not e:
        return None, "", False
    if "://" in e:
        try:
            parsed = urlparse(e)
        except ValueError:
            return None, "", False
        host = parsed.hostname or ""
        # A CIDR written as a URL path (http://10.0.0.0/16) keeps its prefix.
        if parsed.path and re.fullmatch(r"/\d+", parsed.path):
            host += parsed.path
        e = host
    elif "@" in e:  # user@host form without a scheme
        e = e.rsplit("@", 1)[1]

    wildcard = False
    if e.startswith("*."):
        wildcard = True
        e = e[2:]

    # Bracketed IPv6: may carry a port or a CIDR prefix after the bracket.
    if e.startswith("["):
        end = e.find("]")
        if end != -1:
            inner = e[1:end]
            rest = e[end + 1:]
            if rest.startswith("/"):
                e = inner + rest
            elif rest.startswith(":") or rest == "":
                e = inner

    if "/" not in e and ":" in e:
        try:
            ipaddress.ip_address(e)
        except ValueError:
            if e.count(":") == 1:  # host:port, not bare IPv6
                e = e.split(":", 1)[0]

    e = e.rstrip(".")
    net = _as_network(e)
    return net, e, wildcard


def _scope_host(entry: str) -> str:
    """Bare host of a scope entry with userinfo/port/brackets normalised away."""
    return _parse_scope_entry(entry)[1]


_URL_HOST_RE = re.compile(
    r"https?://(?:[^\s/?#\"'`]*@)?(?:\[([0-9a-fA-F:.]+)\]|([^/\s?#:'\"`@)]+))", re.I)
_BARE_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
# Bare integer-encoded IPv4 (hex/octal are unambiguous; decimal needs 8+ digits
# so ports, flags and timestamps are not mistaken for addresses).
_ENCODED_IP_RE = re.compile(
    r"(?<![\w.@-])(0[xX][0-9a-fA-F]{6,}|0[0-7]{7,}|\d{8,10})(?![\w.@-])")
_HOSTNAME = r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}"
# userinfo form without a scheme, e.g. `ssh user@evil.com` or scp `u@h:/x`.
_AT_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9._%-])[A-Za-z0-9._%+-]+@(?:\[([0-9a-fA-F:.]+)\]|("
    + _HOSTNAME + r"|\d{1,3}(?:\.\d{1,3}){3}))(?::\d+)?")
_HOSTNAME_RE = re.compile(
    r"(?<![\w@./-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+([a-zA-Z]{2,24})\b")

_FILE_EXT = frozenset(
    "py js ts tsx jsx mjs cjs json txt md markdown sh bash zsh fish yml yaml toml cfg ini conf log "
    "png jpg jpeg gif webp ico bmp svg css scss sass less html htm xml csv tsv pdf doc docx xls xlsx "
    "zip tar gz tgz bz2 xz 7z rar lock env sample sql db sqlite so dll dylib exe out bin dat bak tmp "
    "swp key pem crt cert pfx pub asc gpg sig c cc cpp cxx h hpp hh go rs rb php java kt kts scala "
    "swift lua pl pm r m mm ttf otf woff woff2 eot map o a class jar war ear apk ipa aab dex smali "
    "gradle properties lock mod sum dockerfile gitignore npmrc".split())

_NOT_TLDS = frozenset(
    "evaluate load path connect close open read write send recv listen accept bind "
    "decode encode parse format split join strip replace find search match compile "
    "execute call apply invoke create update remove append insert push pop init setup "
    "start stop reset flush sync validate verify check print log debug warn error sleep "
    "lock unlock wait release keys values items entries length text content headers body "
    "method status result response request session config settings environ getenv dumps "
    "loads urlopen makefile popen communicate readline readlines writelines".split())


def _looks_ipv6(tok: str) -> bool:
    return "::" in tok or any(c in "abcdefABCDEF" for c in tok)


def hosts_in_command(command: str) -> list[str]:
    """Best-effort extraction of target hosts from a shell command: hostnames from
    http(s) URLs (including userinfo and bracketed IPv6 hosts and integer-encoded
    IPv4 like http://2130706433/), bare IPv4 and IPv6 addresses, integer-encoded
    bare addresses, and bare FQDNs (excluding tokens whose last label is a common
    file extension). Encoded-IP forms are canonicalised in in_scope. Used to
    scope-gate free-form commands without false-positiving on flags/paths/filenames."""
    cmd = command or ""
    raw: list[str] = []
    for m in _URL_HOST_RE.finditer(cmd):
        raw.append(m.group(1) or m.group(2) or "")
    raw += _BARE_IP_RE.findall(cmd)
    raw += [m for m in _IPV6_RE.findall(cmd) if _looks_ipv6(m)]
    raw += _ENCODED_IP_RE.findall(cmd)
    raw += [m.group(1) or m.group(2) for m in _AT_HOST_RE.finditer(cmd)]
    for m in _HOSTNAME_RE.finditer(cmd):
        tld = m.group(1).lower()
        if tld in _FILE_EXT or tld in _NOT_TLDS:
            continue
        if m.end() < len(cmd) and cmd[m.end()] == "(":
            continue
        raw.append(m.group(0))
    seen: set[str] = set()
    out: list[str] = []
    for h in raw:
        host = target_host(h)
        if host and "[" not in host and host not in seen:
            seen.add(host)
            out.append(host)
    return out


def in_scope(target: str, scope: list[str] | None) -> bool:
    """True if target falls within scope. An empty scope is unrestricted by design
    (the UI documents this); a non-empty scope is enforced."""
    entries = [s.strip() for s in (scope or []) if s and s.strip()]
    if not entries:
        return True
    host = target_host(target)
    # Unparseable / malformed targets are out of scope whenever scope is enforced.
    if not host or re.search(r"[\s\[\]]", host):
        return False
    ip = _as_ip(host)
    for entry in entries:
        net, eh, _wildcard = _parse_scope_entry(entry)
        if net is not None:
            if ip is not None and ip in net:
                return True
            continue
        if not eh:
            continue
        eh_ip = _as_ip(eh)
        if ip is not None and eh_ip is not None:
            # Address forms must match as addresses (127.0.0.1 == 2130706433),
            # never as one string being a "subdomain" of another.
            if ip == eh_ip:
                return True
            continue
        if ip is not None and eh_ip is None:
            # An IP target is only in scope via a CIDR or an exact/wildcard entry
            # that is itself an address; a hostname entry never covers an IP.
            continue
        if host == eh or host.endswith("." + eh):
            return True
    return False


_BLOCK_DEV = (
    r"/dev/(?:sd[a-z]|nvme[0-9]|vd[a-z]|hd[a-z]|xvd[a-z]|mmcblk[0-9]|loop[0-9]"
    r"|md[0-9]|dm-[0-9]|mapper/[^\s;|&'\"`)]+|dasd[a-z]|rbd[0-9]|ubiblock[0-9]"
    r"|sr[0-9]|disk/[^\s;|&'\"`)]+)")

_DESTRUCTIVE = [
    re.compile(r"\bmkfs(\.\w+)?\b", re.I),
    re.compile(r"\bdd\b[^\n;|&]*?\bof\s*=\s*['\"]?" + _BLOCK_DEV, re.I),
    re.compile(r"(?:>>?|&>)\s*['\"]?" + _BLOCK_DEV, re.I),
    re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.I),
    re.compile(r"\b(shutdown|reboot|halt|poweroff|init\s+0|init\s+6)\b", re.I),
    re.compile(r"\bchmod\s+-R\s+0?00\s+/(?:\s|$)", re.I),
    re.compile(r"\b(wipefs|shred)\b[^\n]*\s/dev/", re.I),
]

_RM_SEGMENT_SPLIT = re.compile(r"(?:\|\||&&|[;|&\n()])")
_WIPE_TARGETS = {"/", "/*", "/**", "~", "$HOME", "${HOME}", "/etc", "/var", "/usr",
                 "/bin", "/sbin", "/boot", "/lib", "/lib64", "/root", "/home", "/opt",
                 "/sys", "/proc", "/dev", "/srv"}


def _normalise_operand(tok: str) -> str:
    tok = tok.strip()
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "'\"":
        tok = tok[1:-1]
    if tok.startswith("//"):  # // is an aliased root; normpath keeps the double slash
        tok = re.sub(r"^/+", "/", tok)
    return posixpath.normpath(tok)


def _dangerous_rm_target(tok: str) -> bool:
    norm = _normalise_operand(tok)
    return norm in _WIPE_TARGETS


def _dangerous_rm(command: str) -> bool:
    for segment in _RM_SEGMENT_SPLIT.split(command or ""):
        segment = segment.strip()
        if not segment:
            continue
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            tokens = segment.split()
        # A quoted argument that itself contains whitespace (e.g. "rm -rf /"
        # inside os.system(...)) is re-split so the inner command is inspected.
        tokens = [piece for tok in tokens
                  for piece in (re.split(r"\s+", tok) if re.search(r"\s", tok) else [tok])]
        for idx, tok in enumerate(tokens):
            if posixpath.basename(tok) != "rm":
                continue
            recursive = False
            end_opts = False
            operands: list[str] = []
            for arg in tokens[idx + 1:]:
                if not end_opts and arg == "--":
                    end_opts = True
                    continue
                if not end_opts and arg.startswith("--"):
                    if arg[2:].split("=", 1)[0].lower() in ("recursive", "r"):
                        recursive = True
                    continue
                if not end_opts and arg.startswith("-") and len(arg) > 1:
                    if "r" in arg[1:] or "R" in arg[1:]:
                        recursive = True
                    continue
                operands.append(arg)
            # `rm -rf` / `rm --recursive --force` (force optional: `rm -r /`
            # already recurses over the whole tree) on a wipe target.
            if recursive and any(_dangerous_rm_target(o) for o in operands):
                return True
            break
    return False


_SHELL_WRAPPER_RE = re.compile(
    r"(?:\b(?:ba|z|da|k|c|tc)?sh|\bpython[0-9.]*|\bperl|\bruby)\s+(?:-\S+\s+)*-c\s+"
    r"(['\"])(.*?)\1", re.I | re.S)


def is_destructive(command: str) -> bool:
    c = command or ""
    if _dangerous_rm(c) or any(p.search(c) for p in _DESTRUCTIVE):
        return True
    # Also inspect payloads passed to shell/interpreter -c so a destructive rm
    # hidden inside a quoted string (bash -c 'rm -fr /') is not waved through.
    for m in _SHELL_WRAPPER_RE.finditer(c):
        inner = m.group(2)
        if _dangerous_rm(inner) or any(p.search(inner) for p in _DESTRUCTIVE):
            return True
    return False
