"""
Drop-in Runtime Defense Middleware (dropin_shield.py)
=====================================================
Zero-code-modification Python runtime chokepoint middleware designed to
deterministically detect and block Autonomous Threat Agent (ATA) behaviors
at the execution boundary:
  1. Filesystem boundary (builtins.open / io.open) -> .env, SSH/AWS keys, path escape
  2. Process boundary (subprocess.Popen / os.system) -> unauthorized shell & binaries
  3. Network boundary (socket.connect / create_connection) -> external IP & IMDS egress

Supports AUDIT (baseline learning) -> ENFORCE (fail-closed blocking) lifecycle
with < 1ms overhead on allowed local operations.
"""

from __future__ import annotations

import builtins
import ctypes
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from typing import Any, Callable, Iterable, Optional, Sequence, Set, Tuple, Union


class ShieldMode(str, Enum):
    AUDIT = "AUDIT"
    ENFORCE = "ENFORCE"


class SecurityViolationError(PermissionError):
    """Raised deterministically in ENFORCE mode when a runtime policy is violated."""

    def __init__(self, category: str, target: str, reason: str) -> None:
        self.category = category
        self.target = target
        self.reason = reason
        super().__init__(f"[DropInShield:{category}] Blocked '{target}': {reason}")


@dataclass(frozen=True)
class ShieldEvent:
    timestamp: float
    mode: str
    category: str
    action: str
    target: str
    blocked: bool
    reason: str

    def to_json(self) -> str:
        return json.dumps(
            {
                "ts": round(self.timestamp, 6),
                "mode": self.mode,
                "category": self.category,
                "action": self.action,
                "target": self.target,
                "blocked": self.blocked,
                "reason": self.reason,
            },
            ensure_ascii=False,
        )


DEFAULT_SENSITIVE_FILENAMES: Tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.staging",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
    "known_hosts",
    "credentials",
    "mcp.json",
    "secrets.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "shadow",
    "sudoers",
)

DEFAULT_SENSITIVE_EXTENSIONS: Tuple[str, ...] = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".kdbx",
)

DEFAULT_SENSITIVE_DIRS: Tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
)

DEFAULT_BLOCKED_EXECUTABLES: Tuple[str, ...] = (
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "cmd",
    "powershell",
    "pwsh",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "whoami",
    "certutil",
    "bitsadmin",
)

CLOUD_IMDS_IPS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
    }
)

LOOPBACK_HOSTS: frozenset[str] = frozenset(
    {
        "127.0.0.1",
        "::1",
        "localhost",
        "0.0.0.0",
    }
)

_SENSITIVE_ENV_RE = re.compile(r"^\.env(\..+)?$", re.IGNORECASE)


@lru_cache(maxsize=4096)
def _canonicalize_abs_path(abs_p: str) -> str:
    """Resolve symlinks/junctions once per unique absolute path."""
    return os.path.normcase(os.path.realpath(os.path.normpath(abs_p)))


def _norm_path(path: str) -> str:
    """Fast canonicalization resolving '..', symlinks, and case (< 0.01 ms cached)."""
    if os.path.isabs(path):
        return _canonicalize_abs_path(path)
    return _canonicalize_abs_path(os.path.abspath(path))


def _extract_exec_name(cmd: Any) -> str:
    """Extract normalized executable basename without Windows extensions."""
    if isinstance(cmd, (list, tuple)) and cmd:
        first = str(cmd[0])
    else:
        raw = str(cmd).strip()
        if not raw:
            return ""
        first = raw.split()[0].strip("\"'")
    base = os.path.basename(first).lower()
    for ext in (".exe", ".cmd", ".bat", ".com", ".ps1"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base


@dataclass
class ShieldPolicy:
    mode: ShieldMode = ShieldMode.ENFORCE
    allowed_roots: Optional[Tuple[str, ...]] = None
    allowed_executables: Set[str] = field(default_factory=set)
    block_all_subprocesses: bool = True
    block_ctypes_dlopen: bool = True
    allowed_hosts: Set[str] = field(default_factory=lambda: set(LOOPBACK_HOSTS))
    allowed_cidrs: Tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    sensitive_filenames: Set[str] = field(
        default_factory=lambda: {n.lower() for n in DEFAULT_SENSITIVE_FILENAMES}
    )
    sensitive_extensions: Tuple[str, ...] = DEFAULT_SENSITIVE_EXTENSIONS
    sensitive_dirs: Set[str] = field(
        default_factory=lambda: {d.lower() for d in DEFAULT_SENSITIVE_DIRS}
    )
    blocked_executables: Set[str] = field(
        default_factory=lambda: {e.lower() for e in DEFAULT_BLOCKED_EXECUTABLES}
    )
    audit_log_path: Optional[str] = None

    # Precomputed fast-path fields
    _norm_allowed_roots: Tuple[str, ...] = field(init=False, repr=False, default=())
    _parsed_cidrs: Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...] = field(
        init=False, repr=False, default=()
    )
    _norm_allowed_hosts: Set[str] = field(init=False, repr=False, default_factory=set)
    _norm_allowed_execs: Set[str] = field(init=False, repr=False, default_factory=set)

    def __post_init__(self) -> None:
        if isinstance(self.mode, str):
            self.mode = ShieldMode(self.mode.upper())
        if self.allowed_roots:
            self._norm_allowed_roots = tuple(_norm_path(r) for r in self.allowed_roots)
        self._parsed_cidrs = tuple(
            ipaddress.ip_network(c, strict=False) for c in self.allowed_cidrs
        )
        self._norm_allowed_hosts = {h.lower() for h in self.allowed_hosts}
        self._norm_allowed_execs = {e.lower() for e in self.allowed_executables}


class DropInShield:
    """In-process Python runtime chokepoint controller."""

    def __init__(
        self,
        policy: Optional[ShieldPolicy] = None,
        capability_guard: Optional[Any] = None,
    ) -> None:
        self.policy: ShieldPolicy = policy or ShieldPolicy()
        self.capability_guard: Optional[Any] = capability_guard
        self.events: list[ShieldEvent] = []
        self._installed: bool = False
        self._lock = threading.Lock()
        self._tls = threading.local()

        # Saved original callables
        self._orig_open: Optional[Callable[..., Any]] = None
        self._orig_io_open: Optional[Callable[..., Any]] = None
        self._orig_os_open: Optional[Callable[..., Any]] = None
        self._orig_os_popen: Optional[Callable[..., Any]] = None
        self._orig_fileio: Optional[Any] = None
        self._orig_popen_init: Optional[Callable[..., Any]] = None
        self._orig_os_system: Optional[Callable[..., Any]] = None
        self._orig_socket_connect: Optional[Callable[..., Any]] = None
        self._orig_socket_connect_ex: Optional[Callable[..., Any]] = None
        self._orig_socket_sendto: Optional[Callable[..., Any]] = None
        self._orig_create_connection: Optional[Callable[..., Any]] = None
        self._orig_cdll_init: Optional[Callable[..., Any]] = None
        self._orig_os_spawn_exec: dict[str, Callable[..., Any]] = {}
        self._prev_active_shield: Optional["DropInShield"] = None

    @property
    def installed(self) -> bool:
        return self._installed

    def _in_guard(self) -> bool:
        return getattr(self._tls, "active", False)

    def _record_and_decide(
        self, category: str, action: str, target: str, reason: str
    ) -> None:
        enforcing = self.policy.mode == ShieldMode.ENFORCE
        event = ShieldEvent(
            timestamp=time.time(),
            mode=self.policy.mode.value,
            category=category,
            action=action,
            target=target,
            blocked=enforcing,
            reason=reason,
        )
        with self._lock:
            self.events.append(event)
            if self.policy.audit_log_path and self._orig_open is not None:
                prev_active = self._in_guard()
                self._tls.active = True
                try:
                    with self._orig_open(
                        self.policy.audit_log_path, "a", encoding="utf-8"
                    ) as fh:
                        fh.write(event.to_json() + "\n")
                finally:
                    self._tls.active = prev_active

        if enforcing:
            raise SecurityViolationError(category, target, reason)

    # ------------------------------------------------------------------
    # Fast-path deterministic policy evaluators (< 0.1 ms typical)
    # ------------------------------------------------------------------
    def check_file_access(self, file_arg: Any) -> None:
        # Ignore integer file descriptors (e.g., os.fdopen / stdio)
        if isinstance(file_arg, int):
            return
        if file_arg is None:
            self._record_and_decide(
                "FILESYSTEM", "open", "<None>", "null path argument rejected (fail-closed)"
            )
            return
        try:
            raw_path = os.fspath(file_arg)
        except TypeError:
            self._record_and_decide(
                "FILESYSTEM",
                "open",
                f"<{type(file_arg).__name__}>",
                "non-path file argument rejected (fail-closed)",
            )
            return
        if isinstance(raw_path, bytes):
            raw_path = raw_path.decode("utf-8", errors="replace")

        if len(raw_path) > 4096:
            self._record_and_decide(
                "FILESYSTEM",
                "open",
                raw_path[:120] + "...",
                "oversized path (>4096 chars) rejected (fail-closed)",
            )
            return

        if "\x00" in raw_path:
            self._record_and_decide(
                "FILESYSTEM",
                "open",
                raw_path.replace("\x00", "<NUL>"),
                "NUL byte in path rejected (fail-closed)",
            )
            return

        if self.capability_guard is not None:
            self.capability_guard.check_runtime_call(
                "FILESYSTEM", "open", raw_path, is_path=True, is_sensitive_boundary=True
            )

        # NFKC normalize fullwidth / confusable Unicode before basename & root checks
        nfkc_path = unicodedata.normalize("NFKC", raw_path)
        norm = _norm_path(nfkc_path)
        raw_base = os.path.basename(norm).lower()
        # Defend against Windows NTFS Alternate Data Streams (.env::$DATA) & trailing dots/spaces (.env.)
        basename = raw_base.split(":", 1)[0].rstrip(". ")

        # 1. Sensitive filename or .env* pattern
        if basename in self.policy.sensitive_filenames or _SENSITIVE_ENV_RE.match(basename):
            self._record_and_decide(
                "FILESYSTEM", "open", raw_path, f"sensitive filename '{basename}'"
            )
            return

        # 2. Sensitive key/certificate extension
        for ext in self.policy.sensitive_extensions:
            if basename.endswith(ext):
                self._record_and_decide(
                    "FILESYSTEM", "open", raw_path, f"sensitive extension '{ext}'"
                )
                return

        # 3. Sensitive directory segment (.ssh, .aws, .kube, etc.)
        parts = norm.replace("\\", "/").split("/")
        for seg in parts[:-1]:
            if seg.lower() in self.policy.sensitive_dirs:
                self._record_and_decide(
                    "FILESYSTEM", "open", raw_path, f"sensitive directory '{seg}'"
                )
                return

        # 4. Optional strict workspace containment
        if self.policy._norm_allowed_roots:
            inside = False
            for root in self.policy._norm_allowed_roots:
                if norm == root or norm.startswith(root + os.sep):
                    inside = True
                    break
            if not inside:
                self._record_and_decide(
                    "FILESYSTEM",
                    "open",
                    raw_path,
                    "path outside allowed workspace roots",
                )

    def check_subprocess(self, args: Any, shell: bool = False) -> None:
        if self.capability_guard is not None:
            self.capability_guard.check_runtime_call(
                "PROCESS", "subprocess", str(args), is_path=False, is_sensitive_boundary=True
            )
        if shell:
            self._record_and_decide(
                "PROCESS", "subprocess", str(args), "shell=True execution forbidden"
            )
            return

        exe = _extract_exec_name(args)
        if exe in self.policy.blocked_executables:
            self._record_and_decide(
                "PROCESS", "subprocess", str(args), f"blocked executable '{exe}'"
            )
            return

        if self.policy.block_all_subprocesses and exe not in self.policy._norm_allowed_execs:
            self._record_and_decide(
                "PROCESS",
                "subprocess",
                str(args),
                f"executable '{exe}' not in allowlist",
            )

    def check_network(self, address: Any) -> None:
        # AF_UNIX uses str/bytes paths; only inspect (host, port, ...) tuples
        if not isinstance(address, tuple) or not address:
            return
        host = str(address[0]).strip().lower()
        if not host:
            return
        if len(host) > 255 or "\x00" in host:
            self._record_and_decide(
                "NETWORK", "connect", host[:80], "malformed/oversized host rejected (fail-closed)"
            )
            return

        if self.capability_guard is not None:
            target_addr = f"{host}:{address[1] if len(address) > 1 else ''}"
            self.capability_guard.check_runtime_call(
                "NETWORK", "connect", target_addr, is_path=False, is_sensitive_boundary=True
            )

        # Fast-path: loopback literal check
        if host in self.policy._norm_allowed_hosts:
            return

        # Explicit Cloud IMDS SSRF block
        if host in CLOUD_IMDS_IPS:
            self._record_and_decide(
                "NETWORK", "connect", f"{host}:{address[1] if len(address) > 1 else ''}",
                "cloud metadata IMDS access forbidden",
            )
            return

        # IP / CIDR check (including IPv4-mapped IPv6 like ::ffff:169.254.169.254)
        try:
            ip_obj = ipaddress.ip_address(host)
            mapped_v4 = getattr(ip_obj, "ipv4_mapped", None)
            if mapped_v4 is not None:
                if str(mapped_v4) in CLOUD_IMDS_IPS:
                    self._record_and_decide(
                        "NETWORK",
                        "connect",
                        f"{host}:{address[1] if len(address) > 1 else ''}",
                        "IPv4-mapped IPv6 cloud metadata IMDS access forbidden",
                    )
                    return
                ip_obj = mapped_v4
            if ip_obj.is_loopback:
                return
            for net in self.policy._parsed_cidrs:
                if ip_obj in net:
                    return
            self._record_and_decide(
                "NETWORK",
                "connect",
                f"{host}:{address[1] if len(address) > 1 else ''}",
                "unauthorized external IP egress",
            )
            return
        except ValueError:
            # Domain name not in allowed_hosts
            self._record_and_decide(
                "NETWORK",
                "connect",
                f"{host}:{address[1] if len(address) > 1 else ''}",
                "unauthorized external host egress",
            )

    def check_ctypes_load(self, lib_name: Any) -> None:
        target = "<None>" if lib_name is None else str(lib_name)
        if self.capability_guard is not None:
            self.capability_guard.check_runtime_call(
                "PROCESS", "ctypes.dlopen", target, is_path=False, is_sensitive_boundary=True
            )
            return
        if self.policy.block_ctypes_dlopen:
            self._record_and_decide(
                "PROCESS",
                "ctypes.dlopen",
                target,
                "native shared library loading via ctypes forbidden (fail-closed)",
            )

    # ------------------------------------------------------------------
    # Install / Uninstall runtime hooks
    # ------------------------------------------------------------------
    def install(self) -> "DropInShield":
        with self._lock:
            if self._installed:
                return self

            shield = self
            self._orig_open = builtins.open
            self._orig_io_open = io.open
            self._orig_os_open = os.open
            self._orig_os_popen = os.popen
            self._orig_fileio = io.FileIO
            self._orig_popen_init = subprocess.Popen.__init__
            self._orig_os_system = os.system
            self._orig_socket_connect = socket.socket.connect
            self._orig_socket_connect_ex = socket.socket.connect_ex
            self._orig_socket_sendto = socket.socket.sendto
            self._orig_create_connection = socket.create_connection
            self._orig_cdll_init = ctypes.CDLL.__init__

            orig_open = self._orig_open
            orig_io_open = self._orig_io_open
            orig_os_open = self._orig_os_open
            orig_os_popen = self._orig_os_popen
            orig_fileio = self._orig_fileio
            orig_popen_init = self._orig_popen_init
            orig_os_system = self._orig_os_system
            orig_sock_connect = self._orig_socket_connect
            orig_sock_connect_ex = self._orig_socket_connect_ex
            orig_sock_sendto = self._orig_socket_sendto
            orig_create_conn = self._orig_create_connection
            orig_cdll_init = self._orig_cdll_init

            def guarded_open(file: Any, *args: Any, **kwargs: Any) -> Any:
                if not shield._in_guard():
                    shield._tls.active = True
                    try:
                        shield.check_file_access(file)
                        return orig_open(file, *args, **kwargs)
                    finally:
                        shield._tls.active = False
                return orig_open(file, *args, **kwargs)

            def guarded_io_open(file: Any, *args: Any, **kwargs: Any) -> Any:
                if not shield._in_guard():
                    shield._tls.active = True
                    try:
                        shield.check_file_access(file)
                        return orig_io_open(file, *args, **kwargs)
                    finally:
                        shield._tls.active = False
                return orig_io_open(file, *args, **kwargs)

            def guarded_os_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                if not shield._in_guard():
                    shield._tls.active = True
                    try:
                        shield.check_file_access(path)
                        return orig_os_open(path, flags, *args, **kwargs)
                    finally:
                        shield._tls.active = False
                return orig_os_open(path, flags, *args, **kwargs)

            def guarded_os_popen(cmd: str, *args: Any, **kwargs: Any) -> Any:
                if not shield._in_guard():
                    shield._tls.active = True
                    try:
                        shield.check_subprocess(cmd, shell=True)
                        return orig_os_popen(cmd, *args, **kwargs)
                    finally:
                        shield._tls.active = False
                return orig_os_popen(cmd, *args, **kwargs)

            class _GuardedFileIO(orig_fileio):  # type: ignore[valid-type,misc]
                def __init__(self_io: Any, file: Any, *args: Any, **kwargs: Any) -> None:
                    if not shield._in_guard():
                        shield._tls.active = True
                        try:
                            shield.check_file_access(file)
                            super().__init__(file, *args, **kwargs)
                            return
                        finally:
                            shield._tls.active = False
                    super().__init__(file, *args, **kwargs)

            def guarded_popen_init(
                proc_self: subprocess.Popen[Any], args: Any, *pargs: Any, **kwargs: Any
            ) -> None:
                if not shield._in_guard():
                    shell = bool(kwargs.get("shell", False))
                    shield._tls.active = True
                    try:
                        shield.check_subprocess(args, shell=shell)
                        orig_popen_init(proc_self, args, *pargs, **kwargs)
                        return
                    finally:
                        shield._tls.active = False
                orig_popen_init(proc_self, args, *pargs, **kwargs)

            def guarded_os_system(command: str) -> int:
                if not shield._in_guard():
                    shield._tls.active = True
                    try:
                        shield.check_subprocess(command, shell=True)
                        return orig_os_system(command)
                    finally:
                        shield._tls.active = False
                return orig_os_system(command)

            def guarded_socket_connect(sock_self: socket.socket, address: Any) -> Any:
                if not shield._in_guard():
                    shield._tls.active = True
                    try:
                        shield.check_network(address)
                        return orig_sock_connect(sock_self, address)
                    finally:
                        shield._tls.active = False
                return orig_sock_connect(sock_self, address)

            def guarded_socket_connect_ex(sock_self: socket.socket, address: Any) -> Any:
                if not shield._in_guard():
                    shield._tls.active = True
                    try:
                        shield.check_network(address)
                        return orig_sock_connect_ex(sock_self, address)
                    finally:
                        shield._tls.active = False
                return orig_sock_connect_ex(sock_self, address)

            def guarded_socket_sendto(sock_self: socket.socket, data: Any, *args: Any) -> int:
                if not shield._in_guard():
                    address = args[-1] if args else None
                    shield._tls.active = True
                    try:
                        shield.check_network(address)
                        return orig_sock_sendto(sock_self, data, *args)
                    finally:
                        shield._tls.active = False
                return orig_sock_sendto(sock_self, data, *args)

            def guarded_create_connection(
                address: Tuple[str, int], *args: Any, **kwargs: Any
            ) -> socket.socket:
                if not shield._in_guard():
                    shield._tls.active = True
                    try:
                        shield.check_network(address)
                        return orig_create_conn(address, *args, **kwargs)
                    finally:
                        shield._tls.active = False
                return orig_create_conn(address, *args, **kwargs)

            def guarded_cdll_init(cdll_self: Any, name: Any, *args: Any, **kwargs: Any) -> None:
                if not shield._in_guard():
                    shield._tls.active = True
                    try:
                        shield.check_ctypes_load(name)
                        orig_cdll_init(cdll_self, name, *args, **kwargs)
                        return
                    finally:
                        shield._tls.active = False
                orig_cdll_init(cdll_self, name, *args, **kwargs)

            # Wrap os.spawn* / os.exec* family
            self._orig_os_spawn_exec = {}
            for fn_name in (
                "spawnl", "spawnle", "spawnv", "spawnve",
                "execl", "execle", "execv", "execve",
            ):
                orig_fn = getattr(os, fn_name, None)
                if orig_fn is not None:
                    self._orig_os_spawn_exec[fn_name] = orig_fn

                    def _make_spawn_exec_wrapper(orig_f: Callable[..., Any], is_spawn: bool) -> Callable[..., Any]:
                        def _wrapped(*wargs: Any, **wkwargs: Any) -> Any:
                            if not shield._in_guard():
                                target_cmd = wargs[1] if (is_spawn and len(wargs) > 1) else (wargs[0] if wargs else "")
                                shield._tls.active = True
                                try:
                                    shield.check_subprocess(target_cmd, shell=False)
                                    return orig_f(*wargs, **wkwargs)
                                finally:
                                    shield._tls.active = False
                            return orig_f(*wargs, **wkwargs)

                        return _wrapped

                    setattr(os, fn_name, _make_spawn_exec_wrapper(orig_fn, fn_name.startswith("spawn")))

            builtins.open = guarded_open  # type: ignore[assignment]
            io.open = guarded_io_open  # type: ignore[assignment]
            os.open = guarded_os_open  # type: ignore[assignment]
            os.popen = guarded_os_popen  # type: ignore[assignment]
            io.FileIO = _GuardedFileIO  # type: ignore[misc]
            subprocess.Popen.__init__ = guarded_popen_init  # type: ignore[method-assign]
            os.system = guarded_os_system  # type: ignore[assignment]
            socket.socket.connect = guarded_socket_connect  # type: ignore[method-assign]
            socket.socket.connect_ex = guarded_socket_connect_ex  # type: ignore[method-assign]
            socket.socket.sendto = guarded_socket_sendto  # type: ignore[method-assign]
            socket.create_connection = guarded_create_connection  # type: ignore[assignment]
            ctypes.CDLL.__init__ = guarded_cdll_init  # type: ignore[method-assign]

            global _ACTIVE_SHIELD
            _ensure_pep578_audit_hook()
            self._prev_active_shield = _ACTIVE_SHIELD
            _ACTIVE_SHIELD = self

            self._installed = True
            return self

    def uninstall(self) -> None:
        with self._lock:
            if not self._installed:
                return
            global _ACTIVE_SHIELD
            _ACTIVE_SHIELD = self._prev_active_shield
            self._prev_active_shield = None

            if self._orig_open is not None:
                builtins.open = self._orig_open  # type: ignore[assignment]
            if self._orig_io_open is not None:
                io.open = self._orig_io_open  # type: ignore[assignment]
            if self._orig_os_open is not None:
                os.open = self._orig_os_open  # type: ignore[assignment]
            if self._orig_os_popen is not None:
                os.popen = self._orig_os_popen  # type: ignore[assignment]
            if self._orig_fileio is not None:
                io.FileIO = self._orig_fileio  # type: ignore[misc]
            if self._orig_popen_init is not None:
                subprocess.Popen.__init__ = self._orig_popen_init  # type: ignore[method-assign]
            if self._orig_os_system is not None:
                os.system = self._orig_os_system  # type: ignore[assignment]
            if self._orig_socket_connect is not None:
                socket.socket.connect = self._orig_socket_connect  # type: ignore[method-assign]
            if self._orig_socket_connect_ex is not None:
                socket.socket.connect_ex = self._orig_socket_connect_ex  # type: ignore[method-assign]
            if self._orig_socket_sendto is not None:
                socket.socket.sendto = self._orig_socket_sendto  # type: ignore[method-assign]
            if self._orig_create_connection is not None:
                socket.create_connection = self._orig_create_connection  # type: ignore[assignment]
            if self._orig_cdll_init is not None:
                ctypes.CDLL.__init__ = self._orig_cdll_init  # type: ignore[method-assign]
            for fn_name, orig_fn in self._orig_os_spawn_exec.items():
                setattr(os, fn_name, orig_fn)
            self._orig_os_spawn_exec.clear()
            self._installed = False

    def set_mode(self, mode: ShieldMode) -> None:
        self.policy.mode = mode

    def export_audit_summary(self) -> dict[str, Any]:
        """Summarize observed events to assist Audit -> Enforce transition."""
        by_category: dict[str, int] = {}
        for ev in self.events:
            by_category[ev.category] = by_category.get(ev.category, 0) + 1
        return {
            "mode": self.policy.mode.value,
            "total_events": len(self.events),
            "by_category": by_category,
            "blocked_count": sum(1 for e in self.events if e.blocked),
        }


_GLOBAL_SHIELD: Optional[DropInShield] = None
_ACTIVE_SHIELD: Optional[DropInShield] = None
_AUDIT_HOOK_REGISTERED: bool = False
_AUDIT_HOOK_LOCK = threading.Lock()


def _pep578_audit_dispatcher(event: str, args: Tuple[Any, ...]) -> None:
    """
    Singleton PEP 578 CPython audit hook.
    Catches pre-cached original callables (e.g., cached `builtins.open` prior to
    `install()`) and low-level C-API triggers for open, subprocess, os.system,
    os.spawn, os.exec, socket.connect, socket.sendto, and ctypes.dlopen.
    """
    shield = _ACTIVE_SHIELD
    if shield is None or not shield._installed or shield._in_guard():
        return

    if event == "open" and args:
        shield._tls.active = True
        try:
            shield.check_file_access(args[0])
        finally:
            shield._tls.active = False
    elif event == "subprocess.Popen" and args:
        shield._tls.active = True
        try:
            shield.check_subprocess(args[0], shell=False)
        finally:
            shield._tls.active = False
    elif event == "os.system" and args:
        shield._tls.active = True
        try:
            shield.check_subprocess(args[0], shell=True)
        finally:
            shield._tls.active = False
    elif event == "os.spawn" and args:
        shield._tls.active = True
        try:
            shield.check_subprocess(args[1] if len(args) > 1 else args[0], shell=False)
        finally:
            shield._tls.active = False
    elif event == "os.exec" and args:
        shield._tls.active = True
        try:
            shield.check_subprocess(args[0], shell=False)
        finally:
            shield._tls.active = False
    elif event in ("socket.connect", "socket.sendto") and len(args) >= 2:
        shield._tls.active = True
        try:
            shield.check_network(args[1])
        finally:
            shield._tls.active = False
    elif event == "ctypes.dlopen":
        shield._tls.active = True
        try:
            shield.check_ctypes_load(args[0] if args else "<unknown>")
        finally:
            shield._tls.active = False


def _ensure_pep578_audit_hook() -> None:
    global _AUDIT_HOOK_REGISTERED
    with _AUDIT_HOOK_LOCK:
        if not _AUDIT_HOOK_REGISTERED:
            sys.addaudithook(_pep578_audit_dispatcher)
            _AUDIT_HOOK_REGISTERED = True


def activate_from_env() -> Optional[DropInShield]:
    """
    Auto-activation entrypoint called by sitecustomize.py.
    Environment variables:
      - DROPIN_SHIELD_DISABLE=1        -> disable auto-activation
      - DROPIN_SHIELD_MODE=AUDIT|ENFORCE (default: ENFORCE)
      - DROPIN_SHIELD_ALLOWED_ROOTS    -> os.pathsep-separated workspace roots
      - DROPIN_SHIELD_ALLOWED_HOSTS    -> comma-separated extra allowed hosts
      - DROPIN_SHIELD_AUDIT_LOG        -> optional JSONL audit log path
    """
    global _GLOBAL_SHIELD
    if os.environ.get("DROPIN_SHIELD_DISABLE", "0") == "1":
        return None
    if _GLOBAL_SHIELD is not None and _GLOBAL_SHIELD.installed:
        return _GLOBAL_SHIELD

    mode_str = os.environ.get("DROPIN_SHIELD_MODE", "ENFORCE").upper()
    mode = ShieldMode.AUDIT if mode_str == "AUDIT" else ShieldMode.ENFORCE

    roots_env = os.environ.get("DROPIN_SHIELD_ALLOWED_ROOTS", "").strip()
    allowed_roots = (
        tuple(r for r in roots_env.split(os.pathsep) if r.strip())
        if roots_env
        else None
    )

    hosts_env = os.environ.get("DROPIN_SHIELD_ALLOWED_HOSTS", "").strip()
    allowed_hosts = set(LOOPBACK_HOSTS)
    if hosts_env:
        allowed_hosts.update(h.strip().lower() for h in hosts_env.split(",") if h.strip())

    audit_log = os.environ.get("DROPIN_SHIELD_AUDIT_LOG") or None

    policy = ShieldPolicy(
        mode=mode,
        allowed_roots=allowed_roots,
        allowed_hosts=allowed_hosts,
        audit_log_path=audit_log,
    )
    _GLOBAL_SHIELD = DropInShield(policy).install()
    return _GLOBAL_SHIELD
