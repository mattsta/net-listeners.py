#!/usr/bin/env python3
"""Output a colorized list of listening network sockets with their owning processes.

This tool parses files in /proc directly to obtain the list of IPv4 and IPv6
addresses listening on tcp, tcp6, udp, and udp6 ports, along with the PIDs of
processes responsible for the listening.

Due to permission restrictions on Linux, script must be run as root to determine
which PIDs match which listening sockets.

semi-equivalent osquery:
    osqueryi "SELECT po.pid, rtrim(p.cmdline), po.family, po.local_address,
              po.local_port FROM process_open_sockets AS po
              JOIN processes AS p ON po.pid=p.pid WHERE po.state='LISTEN';"
"""

from __future__ import annotations

import argparse
import codecs
import re
import shutil
import socket
import struct
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

# Lazy imports for modules used by optional features
# csv, io, json, signal, time are imported on-demand

# =============================================================================
# Service Name Cache (socket.getservbyport is slow)
# =============================================================================


@lru_cache(maxsize=256)
def get_service_name(port: int) -> str | None:
    """Cached lookup of service name by port number."""
    try:
        return socket.getservbyport(port)
    except OSError:
        return None


# Precompiled regex for local-only address detection
_LOCAL_ONLY_PATTERN = re.compile(
    r"""^(
        (127\.)                |  # 127.0.0.0/8 loopback
        (192\.168\.)           |  # 192.168.0.0/16 private
        (10\.)                 |  # 10.0.0.0/8 private
        (169\.254\.)           |  # 169.254.0.0/16 link-local
        (172\.1[6-9]\.)        |  # 172.16.0.0/12 private
        (172\.2[0-9]\.)        |  # 172.16.0.0/12 private
        (172\.3[0-1]\.)        |  # 172.16.0.0/12 private
        (::1)                  |  # IPv6 loopback
        ([fF][eE]80)           |  # fe80::/10 link-local
        ([fF][cCdD])              # fc00::/7 and fd00::/8 unique local
    )""",
    re.VERBOSE,
)


def is_local_only_address(ip: str) -> bool:
    """Check if an IP address is non-routable (local-only)."""
    if ip in ("0.0.0.0", "::"):
        return False
    return bool(_LOCAL_ONLY_PATTERN.match(ip))


# =============================================================================
# Enums
# =============================================================================


class Protocol(Enum):
    """Network protocol types."""

    TCP = "tcp"
    TCP6 = "tcp6"
    UDP = "udp"
    UDP6 = "udp6"

    @property
    def is_ipv6(self) -> bool:
        return self in (Protocol.TCP6, Protocol.UDP6)

    @property
    def is_udp(self) -> bool:
        return self in (Protocol.UDP, Protocol.UDP6)


class SortMode(Enum):
    """Sort order for listener output."""

    PID = "pid"  # Sort by PID (default, original behavior)
    LOCAL = "local"  # Local/private first, then public/exposed
    PUBLIC = "public"  # Public/exposed first, then local/private
    PORT = "port"  # Sort by port number


class SocketState(Enum):
    """Linux kernel socket states (from /proc/net/*)."""

    # TCP states from include/net/tcp_states.h
    TCP_ESTABLISHED = "01"
    TCP_SYN_SENT = "02"
    TCP_SYN_RECV = "03"
    TCP_FIN_WAIT1 = "04"
    TCP_FIN_WAIT2 = "05"
    TCP_TIME_WAIT = "06"
    TCP_CLOSE = "07"
    TCP_CLOSE_WAIT = "08"
    TCP_LAST_ACK = "09"
    TCP_LISTEN = "0A"
    TCP_CLOSING = "0B"

    # UDP uses TCP_CLOSE (07) for "listening" state
    UDP_LISTEN = "07"

    @classmethod
    def is_listening(cls, state_hex: str, is_udp: bool) -> bool:
        """Check if the given state indicates a listening socket."""
        if is_udp:
            return state_hex == cls.UDP_LISTEN.value
        return state_hex == cls.TCP_LISTEN.value


# =============================================================================
# Data Classes
# =============================================================================


@dataclass(slots=True)
class ProcessInfo:
    """Information about a process owning a socket."""

    pid: int
    cmdline: list[str] = field(default_factory=list)
    user: str | None = None
    systemd_unit: str | None = None  # Systemd unit name (e.g., "nginx.service")

    @property
    def command(self) -> str:
        """Return the command as a single string."""
        return " ".join(self.cmdline) if self.cmdline else ""

    @property
    def name(self) -> str:
        """Return just the process name (first element of cmdline)."""
        if self.cmdline and self.cmdline[0]:
            return Path(self.cmdline[0]).name
        return ""


@dataclass(slots=True)
class Listener:
    """A network socket with its associated processes.

    For LISTEN sockets, remote_* fields are None.
    For ESTABLISHED connections, they contain the remote endpoint.
    """

    ip: str
    port: int
    protocol: Protocol
    inode: int
    state: str = "LISTEN"  # Socket state (LISTEN, ESTABLISHED, etc.)
    remote_ip: str | None = None  # Remote IP for established connections
    remote_port: int | None = None  # Remote port for established connections
    processes: list[ProcessInfo] = field(default_factory=list)

    def is_local_only(self) -> bool:
        """Check if this listener is bound to a non-routable address."""
        return is_local_only_address(self.ip)

    def service_name(self) -> str | None:
        """Try to resolve port number to service name (cached)."""
        return get_service_name(self.port)

    @property
    def address(self) -> str:
        """Return formatted address as ip:port or ip:service."""
        service = self.service_name()
        port_str = service if service else str(self.port)
        return f"{self.ip}:{port_str}"

    @property
    def is_privileged(self) -> bool:
        """Check if this is a privileged port (< 1024)."""
        return self.port < 1024

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        result = {
            "ip": self.ip,
            "port": self.port,
            "protocol": self.protocol.value,
            "inode": self.inode,
            "state": self.state,
            "service": self.service_name(),
            "is_local_only": self.is_local_only(),
            "is_privileged": self.is_privileged,
            "processes": [
                {"pid": p.pid, "cmdline": p.cmdline, "user": p.user}
                for p in self.processes
            ],
        }
        if self.remote_ip is not None:
            result["remote_ip"] = self.remote_ip
            result["remote_port"] = self.remote_port
        return result


# =============================================================================
# Address Conversion Utilities
# =============================================================================


def hex_to_ipv4(hex_addr: str) -> str:
    """Convert /proc IPv4 hex address into standard dotted notation.

    The address in /proc is a 32-bit hex number in host byte order.
    """
    addr_int = int(hex_addr, 16)
    addr_bytes = struct.pack("=L", addr_int)  # Native byte order
    return socket.inet_ntop(socket.AF_INET, addr_bytes)


def hex_to_ipv6(hex_addr: str) -> str:
    """Convert /proc IPv6 hex address into standard notation.

    The address in /proc is stored as 4 32-bit words in host byte order.
    """
    addr_bytes = codecs.decode(hex_addr, "hex")
    # Unpack as 4 big-endian 32-bit integers, repack as native order
    words = struct.unpack("!LLLL", addr_bytes)
    addr_bytes = struct.pack("@IIII", *words)
    return socket.inet_ntop(socket.AF_INET6, addr_bytes)


# =============================================================================
# Proc Filesystem Parsers
# =============================================================================


class ProcNetParser:
    """Parses /proc/net/{tcp,udp,tcp6,udp6} files to extract sockets."""

    PROC_NET_PATH = Path("/proc/net")

    # State hex to name mapping
    STATE_NAMES = {
        "01": "ESTABLISHED",
        "02": "SYN_SENT",
        "03": "SYN_RECV",
        "04": "FIN_WAIT1",
        "05": "FIN_WAIT2",
        "06": "TIME_WAIT",
        "07": "CLOSE",
        "08": "CLOSE_WAIT",
        "09": "LAST_ACK",
        "0A": "LISTEN",
        "0B": "CLOSING",
    }

    def __init__(self, include_all: bool = False) -> None:
        self._listeners: dict[int, Listener] = {}
        self._include_all = include_all

    def parse_all(self) -> dict[int, Listener]:
        """Parse all protocol files and return listeners indexed by inode."""
        self._listeners.clear()

        for protocol in Protocol:
            self._parse_protocol(protocol)

        return self._listeners

    def _parse_protocol(self, protocol: Protocol) -> None:
        """Parse a single /proc/net/{protocol} file."""
        proc_path = self.PROC_NET_PATH / protocol.value

        try:
            content = proc_path.read_text()
        except OSError as e:
            # File might not exist (e.g., IPv6 disabled)
            print(f"Warning: Cannot read {proc_path}: {e}", file=sys.stderr)
            return

        lines = content.splitlines()[1:]  # Skip header

        for line in lines:
            listener = self._parse_line(line, protocol)
            if listener:
                self._listeners[listener.inode] = listener

    def _parse_line(self, line: str, protocol: Protocol) -> Listener | None:
        """Parse a single line from /proc/net/*."""
        fields = line.split()
        if len(fields) < 10:
            return None

        state_hex = fields[3]
        is_listening = SocketState.is_listening(state_hex, protocol.is_udp)

        # Skip non-listening unless include_all mode
        if not is_listening and not self._include_all:
            return None

        # For include_all, only show LISTEN and ESTABLISHED (skip transient states)
        if self._include_all and state_hex not in ("0A", "01"):
            # 0A = LISTEN, 01 = ESTABLISHED
            if not protocol.is_udp:
                return None
            # For UDP, also allow "07" (CLOSE = effectively "listening")
            if state_hex != "07":
                return None

        state_name = self.STATE_NAMES.get(state_hex, "UNKNOWN")

        # Parse local address
        local_addr = fields[1]
        ip_hex, port_hex = local_addr.split(":")
        ip = hex_to_ipv6(ip_hex) if protocol.is_ipv6 else hex_to_ipv4(ip_hex)

        port = int(port_hex, 16)
        inode = int(fields[9])

        # Parse remote address for established connections
        remote_ip = None
        remote_port = None
        if state_hex == "01":  # ESTABLISHED
            remote_addr = fields[2]
            remote_ip_hex, remote_port_hex = remote_addr.split(":")
            if protocol.is_ipv6:
                remote_ip = hex_to_ipv6(remote_ip_hex)
            else:
                remote_ip = hex_to_ipv4(remote_ip_hex)
            remote_port = int(remote_port_hex, 16)

        return Listener(
            ip=ip,
            port=port,
            protocol=protocol,
            inode=inode,
            state=state_name,
            remote_ip=remote_ip,
            remote_port=remote_port,
        )


class FdInodeMapper:
    """Maps socket inodes to their owning processes by scanning /proc/*/fd/.

    Uses glob.iglob for fast single-pass iteration over all process FDs.
    """

    # Cache uid->username lookups
    _uid_cache: dict[int, str] = {}

    def map_inodes_to_processes(self, listeners: dict[int, Listener]) -> None:
        """Populate process information for all listeners."""
        if not listeners:
            return

        import glob
        import os

        target_inodes = set(listeners.keys())
        inode_to_pids: dict[int, list[int]] = {}

        # glob.iglob is faster than Path.glob for large directory trees
        for fd_path in glob.iglob("/proc/[0-9]*/fd/*"):  # noqa: PTH207
            try:
                target = os.readlink(fd_path)  # noqa: PTH115
            except (FileNotFoundError, PermissionError, OSError):
                continue

            if not target.startswith("socket:["):
                continue

            try:
                inode = int(target[8:-1])
            except ValueError:
                continue

            if inode not in target_inodes:
                continue

            # Extract PID from path: /proc/1234/fd/5 -> 1234
            pid = int(fd_path.split("/")[2])
            if inode not in inode_to_pids:
                inode_to_pids[inode] = []
            inode_to_pids[inode].append(pid)

        # Batch read process info for all unique PIDs at once
        all_pids = {pid for pids in inode_to_pids.values() for pid in pids}
        pid_to_info: dict[int, ProcessInfo] = {}
        for pid in all_pids:
            proc_info = self._get_process_info(pid)
            if proc_info:
                pid_to_info[pid] = proc_info

        # Populate listeners from cache
        for inode, listener in listeners.items():
            for pid in inode_to_pids.get(inode, []):
                if pid in pid_to_info:
                    listener.processes.append(pid_to_info[pid])

    def _get_process_info(self, pid: int) -> ProcessInfo | None:
        """Read process information from /proc/{pid}/."""
        proc_dir = Path(f"/proc/{pid}")

        try:
            # Read command line (null-byte separated)
            with (proc_dir / "cmdline").open("rb") as f:
                cmdline_raw = f.read().decode("utf-8", errors="replace")
            cmdline = cmdline_raw.rstrip("\0").split("\0")

            # Read user from status file - only parse the line we need
            user = None
            try:
                with (proc_dir / "status").open() as f:
                    for line in f:
                        if line.startswith("Uid:"):
                            uid = int(line.split()[1])
                            user = self._get_username(uid)
                            break
            except OSError:
                pass

            # Read systemd unit from cgroup
            systemd_unit = None
            try:
                with (proc_dir / "cgroup").open() as f:
                    for line in f:
                        if line.startswith("0::"):
                            cgroup_path_str = line[3:].strip()
                            parts = cgroup_path_str.strip("/").split("/")
                            if parts:
                                unit = parts[-1]
                                if unit.endswith((".service", ".scope", ".slice")):
                                    systemd_unit = unit
                            break
            except OSError:
                pass

            return ProcessInfo(
                pid=pid, cmdline=cmdline, user=user, systemd_unit=systemd_unit
            )
        except (FileNotFoundError, PermissionError, OSError):
            return None

    def _get_username(self, uid: int) -> str:
        """Get username from uid with caching."""
        if uid in self._uid_cache:
            return self._uid_cache[uid]
        try:
            import pwd

            username = pwd.getpwuid(uid).pw_name
        except (KeyError, ImportError):
            username = str(uid)
        self._uid_cache[uid] = username
        return username


class ListenerScanner:
    """Orchestrates scanning for all listening sockets and their processes."""

    def __init__(self, include_all: bool = False) -> None:
        self._parser = ProcNetParser(include_all=include_all)
        self._mapper = FdInodeMapper()

    def scan(self) -> list[Listener]:
        """Scan for all listening sockets and return them with process info."""
        listeners = self._parser.parse_all()
        self._mapper.map_inodes_to_processes(listeners)
        return list(listeners.values())


# =============================================================================
# Analysis Layer - Aggregation and Grouping
# =============================================================================


@dataclass(slots=True)
class AggregatedProcess:
    """A process command with its count and representative PID."""

    command: str
    count: int
    representative_pid: int
    user: str | None = None
    systemd_unit: str | None = None

    @property
    def display_pid(self) -> str:
        """Return PID display: actual PID if count=1, else '...'."""
        if self.count == 1:
            return f"{self.representative_pid:5}"
        return "  ..."

    @property
    def display_command(self) -> str:
        """Return command with count prefix if aggregated."""
        if self.count > 1:
            return f"({self.count}x) {self.command}"
        return self.command


@dataclass(slots=True)
class AggregatedListener:
    """A listener aggregated by (ip, port, protocol) with merged processes.

    Multiple socket inodes can exist for the same address (e.g., nginx workers
    each have their own socket). This class merges them into a single entry.

    For ESTABLISHED connections, state/remote info is preserved (no aggregation).
    """

    ip: str
    port: int
    protocol: Protocol
    processes: list[AggregatedProcess] = field(default_factory=list)
    socket_count: int = 1  # How many raw listeners were merged
    state: str = "LISTEN"  # Socket state
    remote_ip: str | None = None  # Remote IP for established connections
    remote_port: int | None = None  # Remote port for established connections

    def is_local_only(self) -> bool:
        """Check if bound to a non-routable address."""
        return is_local_only_address(self.ip)

    def service_name(self) -> str | None:
        """Try to resolve port to service name (cached)."""
        return get_service_name(self.port)

    @property
    def address_numeric(self) -> str:
        """Return IP:port with numeric port only."""
        return f"{self.ip}:{self.port}"

    @property
    def first_pid(self) -> int:
        """Return the first/lowest PID for sorting."""
        if self.processes:
            return self.processes[0].representative_pid
        return 0


class ListenerAnalyzer:
    """Analyzes and aggregates raw listeners into a compact representation.

    Performs multi-pass analysis:
    1. Group listeners by (ip, port, protocol) - merges duplicate sockets
       For non-LISTEN states, also include state/remote to avoid merging
    2. Merge all processes across grouped listeners
    3. Aggregate duplicate process commands with counts
    """

    def analyze(self, listeners: list[Listener]) -> list[AggregatedListener]:
        """Analyze raw listeners and return aggregated results."""
        # Pass 1: Group by key
        # LISTEN sockets: group by (ip, port, protocol) to aggregate workers
        # ESTABLISHED etc: include state/remote so each connection stays separate
        groups: dict[tuple, list[Listener]] = {}
        for listener in listeners:
            if listener.state == "LISTEN":
                key = (
                    listener.ip,
                    listener.port,
                    listener.protocol,
                    "LISTEN",
                    None,
                    None,
                )
            else:
                # Include remote endpoint so established connections aren't merged
                key = (
                    listener.ip,
                    listener.port,
                    listener.protocol,
                    listener.state,
                    listener.remote_ip,
                    listener.remote_port,
                )
            if key not in groups:
                groups[key] = []
            groups[key].append(listener)

        # Pass 2: Create AggregatedListeners with merged processes
        result: list[AggregatedListener] = []
        for key, group in groups.items():
            ip, port, protocol, state, remote_ip, remote_port = key
            aggregated = self._aggregate_group(
                ip, port, protocol, state, remote_ip, remote_port, group
            )
            result.append(aggregated)

        return result

    def _aggregate_group(
        self,
        ip: str,
        port: int,
        protocol: Protocol,
        state: str,
        remote_ip: str | None,
        remote_port: int | None,
        listeners: list[Listener],
    ) -> AggregatedListener:
        """Aggregate a group of listeners sharing the same address."""
        # Collect all unique processes by PID
        seen_pids: set[int] = set()
        all_processes: list[ProcessInfo] = []

        for listener in listeners:
            for proc in listener.processes:
                if proc.pid not in seen_pids:
                    seen_pids.add(proc.pid)
                    all_processes.append(proc)

        # Pass 3: Aggregate by command string
        aggregated_procs = self._aggregate_processes(all_processes)

        return AggregatedListener(
            ip=ip,
            port=port,
            protocol=protocol,
            processes=aggregated_procs,
            socket_count=len(listeners),
            state=state,
            remote_ip=remote_ip,
            remote_port=remote_port,
        )

    def _aggregate_processes(
        self, processes: list[ProcessInfo]
    ) -> list[AggregatedProcess]:
        """Aggregate processes by command, counting duplicates."""
        from collections import Counter

        # Count commands and track first occurrence
        cmd_counts: Counter[str] = Counter()
        cmd_to_first: dict[str, ProcessInfo] = {}

        for proc in processes:
            cmd = proc.command
            cmd_counts[cmd] += 1
            if cmd not in cmd_to_first:
                cmd_to_first[cmd] = proc

        # Create aggregated processes, sorted by: unique first, then by PID
        result: list[AggregatedProcess] = []
        for cmd in sorted(
            cmd_counts.keys(),
            key=lambda c: (cmd_counts[c] > 1, cmd_to_first[c].pid),
        ):
            first_proc = cmd_to_first[cmd]
            result.append(
                AggregatedProcess(
                    command=cmd,
                    count=cmd_counts[cmd],
                    representative_pid=first_proc.pid,
                    user=first_proc.user,
                    systemd_unit=first_proc.systemd_unit,
                )
            )

        return result


# =============================================================================
# Output Formatters
# =============================================================================


class Color:
    """ANSI color codes for terminal output."""

    HEADER = "\033[95m"
    BLUE = "\033[94m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    UNDERLINE = "\033[4m"
    END = "\033[0m"

    @classmethod
    def disable(cls) -> None:
        """Disable all colors (for non-TTY output)."""
        cls.HEADER = ""
        cls.BLUE = ""
        cls.GREEN = ""
        cls.YELLOW = ""
        cls.RED = ""
        cls.BOLD = ""
        cls.UNDERLINE = ""
        cls.END = ""


# =============================================================================
# Table Row Abstraction - Unified Display Model
# =============================================================================


@dataclass(slots=True)
class TableRow:
    """A single displayable row in the table output.

    This abstraction unifies standard and compact mode output, ensuring
    consistent column layout and formatting across all display modes.
    """

    proto: str
    address: str  # IP:port (always numeric)
    service: str  # Service name or empty string
    pid: str  # PID as string (may be "..." for aggregated)
    user: str | None
    systemd_unit: str | None  # Systemd unit name
    command: str
    is_local: bool  # For color selection
    is_privileged: bool = False  # Port < 1024
    is_continuation: bool = False  # Continuation lines omit proto/address/service
    state: str = "LISTEN"  # Socket state
    remote_address: str | None = None  # Remote IP:port for established connections

    # For sorting - stored but not displayed
    sort_port: int = 0
    sort_ip: str = ""
    sort_pid: int = 0


@dataclass(slots=True)
class ColumnLayout:
    """Defines column widths for consistent table formatting.

    Single Point of Responsibility: Change column widths here only.
    """

    proto: int = 5
    state: int = 11  # ESTABLISHED is longest state name
    address: int = 22
    remote: int = 22  # Remote address (for established connections)
    service: int = 10
    pid: int = 5
    user: int = 10
    unit: int = 20  # Systemd unit name
    # command takes remaining terminal width

    @property
    def prefix_width(self) -> int:
        """Width of all columns before PID (for continuation line indentation)."""
        # proto + space + address + space + service + space
        return self.proto + 1 + self.address + 1 + self.service + 1

    @property
    def prefix_width_no_service(self) -> int:
        """Width before PID when service column is hidden (legacy mode)."""
        # proto + space + address + space
        return self.proto + 1 + self.address + 1


class OutputFormatter(ABC):
    """Abstract base class for output formatters."""

    @abstractmethod
    def format(self, listeners: list[Listener]) -> str:
        """Format the list of listeners for output."""
        ...


class TableFormatter(OutputFormatter):
    """Formats listeners as a colorized table for terminal display.

    Uses TableRow abstraction for consistent formatting across modes:
    - Standard mode: one row per process
    - Compact mode (-c): aggregated rows with process counts

    Column layout (consistent across all modes):
    - Proto (5 chars)
    - Listening (22 chars) - IP:port numeric
    - Service (10 chars) - port name if resolvable
    - PID (5 chars)
    - User (optional, 10 chars)
    - Process (remaining)
    """

    # Shared column layout - Single Point of Responsibility
    LAYOUT = ColumnLayout()

    def __init__(
        self,
        show_all_pids: bool = True,
        compact: bool = False,
        show_user: bool = False,
        show_unit: bool = False,
        show_all_connections: bool = False,
        sort_mode: SortMode = SortMode.PID,
        terminal_width: int | None = None,
    ):
        self.show_all_pids = show_all_pids
        self.compact = compact
        self.show_user = show_user
        self.show_unit = show_unit
        self.show_all_connections = show_all_connections
        self.sort_mode = sort_mode
        self.terminal_width = terminal_width or self._get_terminal_width()

    def _get_terminal_width(self) -> int:
        """Get terminal width, defaulting to 80."""
        try:
            return shutil.get_terminal_size().columns
        except Exception:
            return 80

    def format(self, listeners: list[Listener]) -> str:
        """Format listeners as a colorized table."""
        if not listeners:
            return "No listening sockets found.\n"

        # Convert to unified TableRow format
        if self.compact:
            rows = self._build_rows_compact(listeners)
        else:
            rows = self._build_rows_standard(listeners)

        # Sort rows
        rows = self._sort_rows(rows)

        # Render with unified formatter
        return self._render_table(rows)

    # -------------------------------------------------------------------------
    # Sort Key - Single Implementation for Both Modes
    # -------------------------------------------------------------------------

    def _sort_key(self, row: TableRow) -> tuple:
        """Generate sort key based on sort_mode. Works for any TableRow."""
        if self.sort_mode == SortMode.LOCAL:
            return (not row.is_local, row.sort_port, row.sort_ip, row.sort_pid)
        elif self.sort_mode == SortMode.PUBLIC:
            return (row.is_local, row.sort_port, row.sort_ip, row.sort_pid)
        elif self.sort_mode == SortMode.PORT:
            return (row.sort_port, row.sort_ip, row.sort_pid)
        else:  # SortMode.PID (default)
            # Unknown PIDs (0) sort first, then by PID
            if row.sort_pid > 0:
                return (1, row.sort_pid, row.sort_ip, row.sort_port)
            return (0, row.sort_port, row.sort_ip, row.sort_port)

    def _sort_rows(self, rows: list[TableRow]) -> list[TableRow]:
        """Sort rows, keeping continuation rows with their parent."""
        # Group rows: each primary row followed by its continuations
        groups: list[list[TableRow]] = []
        current_group: list[TableRow] = []

        for row in rows:
            if row.is_continuation and current_group:
                current_group.append(row)
            else:
                if current_group:
                    groups.append(current_group)
                current_group = [row]

        if current_group:
            groups.append(current_group)

        # Sort groups by their primary row
        groups.sort(key=lambda g: self._sort_key(g[0]))

        # Flatten back to list
        return [row for group in groups for row in group]

    # -------------------------------------------------------------------------
    # Row Builders - Convert Domain Objects to TableRows
    # -------------------------------------------------------------------------

    def _build_rows_standard(self, listeners: list[Listener]) -> list[TableRow]:
        """Build TableRows from raw Listener objects (standard mode)."""
        rows: list[TableRow] = []

        for listener in listeners:
            addr = f"{listener.ip}:{listener.port}"
            service = listener.service_name() or ""
            is_local = listener.is_local_only()
            is_privileged = listener.is_privileged
            remote_addr = None
            if listener.remote_ip and listener.remote_port:
                remote_addr = f"{listener.remote_ip}:{listener.remote_port}"

            if not listener.processes:
                rows.append(
                    TableRow(
                        proto=listener.protocol.value,
                        address=addr,
                        service=service,
                        pid="?",
                        user="?",
                        systemd_unit=None,
                        command="UNKNOWN (must be root)",
                        is_local=is_local,
                        is_privileged=is_privileged,
                        state=listener.state,
                        remote_address=remote_addr,
                        sort_port=listener.port,
                        sort_ip=listener.ip,
                        sort_pid=0,
                    )
                )
                continue

            processes = (
                listener.processes if self.show_all_pids else listener.processes[:1]
            )
            first = True

            for proc in processes:
                rows.append(
                    TableRow(
                        proto=listener.protocol.value,
                        address=addr,
                        service=service,
                        pid=str(proc.pid),
                        user=proc.user,
                        systemd_unit=proc.systemd_unit,
                        command=proc.command,
                        is_local=is_local,
                        is_privileged=is_privileged,
                        is_continuation=not first,
                        state=listener.state,
                        remote_address=remote_addr,
                        sort_port=listener.port,
                        sort_ip=listener.ip,
                        sort_pid=proc.pid,
                    )
                )
                first = False

        return rows

    def _build_rows_compact(self, listeners: list[Listener]) -> list[TableRow]:
        """Build TableRows from aggregated listeners (compact mode)."""
        rows: list[TableRow] = []

        analyzer = ListenerAnalyzer()
        aggregated = analyzer.analyze(listeners)

        for agg in aggregated:
            addr = agg.address_numeric
            service = agg.service_name() or ""
            is_local = agg.is_local_only()
            is_privileged = agg.port < 1024

            # Build remote address string for established connections
            remote_addr = None
            if agg.remote_ip is not None:
                remote_addr = f"{agg.remote_ip}:{agg.remote_port}"

            if not agg.processes:
                rows.append(
                    TableRow(
                        proto=agg.protocol.value,
                        address=addr,
                        service=service,
                        pid="?",
                        user="?",
                        systemd_unit=None,
                        command="UNKNOWN",
                        is_local=is_local,
                        is_privileged=is_privileged,
                        state=agg.state,
                        remote_address=remote_addr,
                        sort_port=agg.port,
                        sort_ip=agg.ip,
                        sort_pid=0,
                    )
                )
                continue

            first = True
            for proc in agg.processes:
                rows.append(
                    TableRow(
                        proto=agg.protocol.value,
                        address=addr,
                        service=service,
                        pid=proc.display_pid.strip(),
                        user=proc.user,
                        systemd_unit=proc.systemd_unit,
                        command=proc.display_command,
                        is_local=is_local,
                        is_privileged=is_privileged,
                        is_continuation=not first,
                        state=agg.state,
                        remote_address=remote_addr,
                        sort_port=agg.port,
                        sort_ip=agg.ip,
                        sort_pid=proc.representative_pid,
                    )
                )
                first = False

        return rows

    # -------------------------------------------------------------------------
    # Unified Table Renderer
    # -------------------------------------------------------------------------

    def _render_table(self, rows: list[TableRow]) -> str:
        """Render TableRows as formatted output. Single code path for all modes."""
        lines: list[str] = []
        L = self.LAYOUT

        # Build header dynamically based on options
        header_parts = [
            f"{Color.HEADER}",
            f"{'Proto':^{L.proto}} ",
        ]
        if self.show_all_connections:
            header_parts.append(f"{'State':<{L.state}} ")
        header_parts.extend(
            [
                f"{'Listening':^{L.address}} ",
            ]
        )
        if self.show_all_connections:
            header_parts.append(f"{'Remote':^{L.remote}} ")
        header_parts.extend(
            [
                f"{'Service':^{L.service}} ",
                f"{'PID':>{L.pid}} ",
            ]
        )
        if self.show_user:
            header_parts.append(f"{'User':<{L.user}} ")
        if self.show_unit:
            header_parts.append(f"{'Unit':<{L.unit}} ")
        header_parts.append(f"{'Process':<30}")
        header = "".join(header_parts)
        lines.append(header)

        # Rows
        for row in rows:
            lines.append(self._render_row(row))

        lines.append(Color.END)
        return "\n".join(lines)

    def _render_row(self, row: TableRow) -> str:
        """Render a single TableRow."""
        L = self.LAYOUT
        color = Color.BLUE if row.is_local else Color.RED
        # Use YELLOW for established connections
        if row.state == "ESTABLISHED":
            color = Color.YELLOW
        # Add BOLD for privileged ports (< 1024)
        if row.is_privileged and not row.is_continuation:
            color = f"{Color.BOLD}{color}"
        user = (row.user or "?")[: L.user] if self.show_user else None
        unit = (row.systemd_unit or "-")[: L.unit] if self.show_unit else None

        if row.is_continuation:
            # Continuation line: indent to PID column
            indent_width = L.prefix_width
            if self.show_all_connections:
                indent_width += (
                    L.state + 1 + L.remote + 1
                )  # state + space + remote + space
            indent = " " * indent_width
            parts = [f"{indent}{row.pid:>{L.pid}} "]
            if self.show_user:
                parts.append(f"{user:<{L.user}} ")
            if self.show_unit:
                parts.append(f"{unit:<{L.unit}} ")
            parts.append(row.command)
            line = "".join(parts)
            return self._truncate(line, "")
        else:
            # Primary line: full columns with color
            service = row.service[: L.service]
            parts = [
                f"{color}",
                f"{row.proto:{L.proto}} ",
            ]
            if self.show_all_connections:
                parts.append(f"{row.state:{L.state}} ")
            parts.append(f"{row.address:{L.address}} ")
            if self.show_all_connections:
                remote = (row.remote_address or "-")[: L.remote]
                parts.append(f"{remote:{L.remote}} ")
            parts.extend(
                [
                    f"{service:{L.service}} ",
                    f"{row.pid:>{L.pid}} ",
                ]
            )
            if self.show_user:
                parts.append(f"{user:<{L.user}} ")
            if self.show_unit:
                parts.append(f"{unit:<{L.unit}} ")
            parts.append(row.command)
            line = "".join(parts)
            return self._truncate(line, color)

    def _truncate(self, line: str, color: str) -> str:
        """Truncate line to terminal width, accounting for color codes."""
        color_len = len(color) if color else 0
        max_len = self.terminal_width + color_len
        if len(line) > max_len:
            return line[: max_len - 3] + "..."
        return line


class JsonFormatter(OutputFormatter):
    """Formats listeners as JSON."""

    def __init__(self, pretty: bool = True):
        self.pretty = pretty

    def format(self, listeners: list[Listener]) -> str:
        """Format listeners as JSON."""
        import json

        data = [listener.to_dict() for listener in listeners]
        if self.pretty:
            return json.dumps(data, indent=2)
        return json.dumps(data)


class CsvFormatter(OutputFormatter):
    """Formats listeners as CSV."""

    def format(self, listeners: list[Listener]) -> str:
        """Format listeners as CSV."""
        import csv
        import io

        output = io.StringIO()
        writer = csv.writer(output)

        # Header
        writer.writerow(
            [
                "protocol",
                "ip",
                "port",
                "service",
                "local_only",
                "privileged",
                "pid",
                "user",
                "command",
            ]
        )

        for listener in listeners:
            if listener.processes:
                for proc in listener.processes:
                    writer.writerow(
                        [
                            listener.protocol.value,
                            listener.ip,
                            listener.port,
                            listener.service_name() or "",
                            listener.is_local_only(),
                            listener.is_privileged,
                            proc.pid,
                            proc.user or "",
                            proc.command,
                        ]
                    )
            else:
                writer.writerow(
                    [
                        listener.protocol.value,
                        listener.ip,
                        listener.port,
                        listener.service_name() or "",
                        listener.is_local_only(),
                        listener.is_privileged,
                        "",
                        "",
                        "UNKNOWN",
                    ]
                )

        return output.getvalue()


class PrometheusFormatter(OutputFormatter):
    """Formats listeners as Prometheus metrics.

    Produces metrics suitable for node_exporter textfile collector or
    direct scraping. Each listener becomes a gauge with labels.
    """

    METRIC_NAME = "net_listener_info"

    def format(self, listeners: list[Listener]) -> str:
        """Format listeners as Prometheus exposition format."""
        lines: list[str] = []

        # Metric metadata
        lines.append(
            f"# HELP {self.METRIC_NAME} Network listener information (value is always 1)"
        )
        lines.append(f"# TYPE {self.METRIC_NAME} gauge")

        for listener in listeners:
            service = listener.service_name() or ""
            is_local = "1" if listener.is_local_only() else "0"
            is_privileged = "1" if listener.is_privileged else "0"

            if listener.processes:
                for proc in listener.processes:
                    labels = self._format_labels(
                        ip=listener.ip,
                        port=str(listener.port),
                        protocol=listener.protocol.value,
                        service=service,
                        local_only=is_local,
                        privileged=is_privileged,
                        pid=str(proc.pid),
                        user=proc.user or "",
                        process=proc.name,
                    )
                    lines.append(f"{self.METRIC_NAME}{{{labels}}} 1")
            else:
                labels = self._format_labels(
                    ip=listener.ip,
                    port=str(listener.port),
                    protocol=listener.protocol.value,
                    service=service,
                    local_only=is_local,
                    privileged=is_privileged,
                    pid="",
                    user="",
                    process="unknown",
                )
                lines.append(f"{self.METRIC_NAME}{{{labels}}} 1")

        return "\n".join(lines) + "\n"

    def _format_labels(self, **kwargs: str) -> str:
        """Format label key-value pairs for Prometheus."""
        parts = []
        for key, value in kwargs.items():
            # Escape special characters in label values
            escaped = (
                value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
            )
            parts.append(f'{key}="{escaped}"')
        return ",".join(parts)


# =============================================================================
# Filtering
# =============================================================================


@dataclass(slots=True)
class PortRange:
    """A range of ports (inclusive)."""

    start: int
    end: int

    def __contains__(self, port: int) -> bool:
        return self.start <= port <= self.end

    @classmethod
    def parse(cls, spec: str) -> PortRange:
        """Parse a port range spec like '1024-2048' or '80'."""
        if "-" in spec:
            start, end = spec.split("-", 1)
            return cls(int(start.strip()), int(end.strip()))
        port = int(spec.strip())
        return cls(port, port)


@dataclass(slots=True)
class ListenerFilter:
    """Filters for selecting which listeners to display."""

    ports: set[int] | None = None
    port_ranges: list[PortRange] | None = None
    protocols: set[Protocol] | None = None
    process_pattern: re.Pattern[str] | None = None
    local_only: bool | None = (
        None  # None = show all, True = local only, False = exposed only
    )
    ipv4_only: bool = False
    ipv6_only: bool = False
    privileged_only: bool = False  # Only show ports < 1024

    def _port_matches(self, port: int) -> bool:
        """Check if port matches any port filter."""
        # If no port filters, match all
        if not self.ports and not self.port_ranges:
            return True

        # Check explicit ports
        if self.ports and port in self.ports:
            return True

        # Check port ranges
        if self.port_ranges:
            for pr in self.port_ranges:
                if port in pr:
                    return True

        # If we have port filters but didn't match, fail
        return not (self.ports or self.port_ranges)

    def matches(self, listener: Listener) -> bool:
        """Check if a listener matches all filter criteria."""
        if not self._port_matches(listener.port):
            return False

        if self.protocols and listener.protocol not in self.protocols:
            return False

        if self.local_only is not None:
            if self.local_only != listener.is_local_only():
                return False

        if self.ipv4_only and listener.protocol.is_ipv6:
            return False

        if self.ipv6_only and not listener.protocol.is_ipv6:
            return False

        if self.privileged_only and not listener.is_privileged:
            return False

        if self.process_pattern:
            # Check if any process matches the pattern
            if not listener.processes:
                return False
            if not any(
                self.process_pattern.search(p.command) for p in listener.processes
            ):
                return False

        return True

    def apply(self, listeners: list[Listener]) -> list[Listener]:
        """Apply filters to a list of listeners."""
        return [l for l in listeners if self.matches(l)]


# =============================================================================
# Security Auditing
# =============================================================================


@dataclass(slots=True)
class SecurityAuditResult:
    """Result of a security audit against allowed ports."""

    listener: Listener
    violation_type: str  # "unexpected_port", "unexpected_exposed", "unknown_process"

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "violation_type": self.violation_type,
            "listener": self.listener.to_dict(),
        }


class SecurityAuditor:
    """Audits listeners against a set of allowed/expected ports."""

    def __init__(
        self,
        allowed_ports: set[int] | None = None,
        allowed_exposed_ports: set[int] | None = None,
        allowed_processes: set[str] | None = None,
    ):
        self.allowed_ports = allowed_ports
        self.allowed_exposed_ports = allowed_exposed_ports
        self.allowed_processes = allowed_processes

    def audit(self, listeners: list[Listener]) -> list[SecurityAuditResult]:
        """Audit listeners and return any violations."""
        violations: list[SecurityAuditResult] = []

        for listener in listeners:
            # Check if port is in allowed list
            if self.allowed_ports is not None:
                if listener.port not in self.allowed_ports:
                    violations.append(SecurityAuditResult(listener, "unexpected_port"))
                    continue

            # Check if exposed port is in allowed exposed list
            if self.allowed_exposed_ports is not None:
                if not listener.is_local_only():
                    if listener.port not in self.allowed_exposed_ports:
                        violations.append(
                            SecurityAuditResult(listener, "unexpected_exposed")
                        )
                        continue

            # Check if process is in allowed list
            if self.allowed_processes is not None:
                if listener.processes:
                    process_names = {p.name for p in listener.processes}
                    if not process_names & self.allowed_processes:
                        violations.append(
                            SecurityAuditResult(listener, "unknown_process")
                        )

        return violations


class AuditFormatter:
    """Formats security audit results for output."""

    def format(self, violations: list[SecurityAuditResult]) -> str:
        """Format audit violations for display."""
        if not violations:
            return f"{Color.GREEN}✓ No security violations found.{Color.END}\n"

        lines: list[str] = []
        lines.append(f"{Color.RED}{Color.BOLD}⚠ Security Audit Violations:{Color.END}")
        lines.append("")

        for v in violations:
            listener = v.listener
            if v.violation_type == "unexpected_port":
                msg = f"Unexpected port {listener.port}"
            elif v.violation_type == "unexpected_exposed":
                msg = f"Port {listener.port} exposed but not in allowed list"
            else:
                msg = f"Unknown process on port {listener.port}"

            procs = ", ".join(p.name or str(p.pid) for p in listener.processes) or "?"
            lines.append(
                f"  {Color.RED}•{Color.END} {msg}: {listener.address} ({procs})"
            )

        lines.append("")
        return "\n".join(lines)

    def format_json(self, violations: list[SecurityAuditResult]) -> str:
        """Format audit violations as JSON."""
        import json

        return json.dumps([v.to_dict() for v in violations], indent=2)


# =============================================================================
# Baseline/Diff Mode
# =============================================================================


@dataclass(slots=True)
class BaselineEntry:
    """A single entry in the baseline."""

    protocol: str
    ip: str
    port: int
    service: str | None
    process_names: set[str]

    def key(self) -> tuple[str, str, int]:
        """Return unique key for this entry."""
        return (self.protocol, self.ip, self.port)

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "protocol": self.protocol,
            "ip": self.ip,
            "port": self.port,
            "service": self.service,
            "process_names": sorted(self.process_names),
        }

    @classmethod
    def from_dict(cls, data: dict) -> BaselineEntry:
        """Create from dictionary."""
        return cls(
            protocol=data["protocol"],
            ip=data["ip"],
            port=data["port"],
            service=data.get("service"),
            process_names=set(data.get("process_names", [])),
        )


class BaselineManager:
    """Manages saving and comparing baselines."""

    @staticmethod
    def create_baseline(listeners: list[Listener]) -> list[BaselineEntry]:
        """Create baseline entries from current listeners."""
        entries: list[BaselineEntry] = []
        for listener in listeners:
            process_names = {p.name for p in listener.processes if p.name}
            entries.append(
                BaselineEntry(
                    protocol=listener.protocol.value,
                    ip=listener.ip,
                    port=listener.port,
                    service=listener.service_name(),
                    process_names=process_names,
                )
            )
        return entries

    @staticmethod
    def save_baseline(entries: list[BaselineEntry], path: Path) -> None:
        """Save baseline to file."""
        import json
        import time

        data = {
            "version": 1,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "entries": [e.to_dict() for e in entries],
        }
        path.write_text(json.dumps(data, indent=2))

    @staticmethod
    def load_baseline(path: Path) -> list[BaselineEntry]:
        """Load baseline from file."""
        import json

        data = json.loads(path.read_text())
        return [BaselineEntry.from_dict(e) for e in data.get("entries", [])]

    @staticmethod
    def compare(
        current: list[BaselineEntry], baseline: list[BaselineEntry]
    ) -> tuple[
        list[BaselineEntry],
        list[BaselineEntry],
        list[tuple[BaselineEntry, BaselineEntry]],
    ]:
        """Compare current state against baseline.

        Returns: (new_entries, removed_entries, changed_entries)
        Changed entries are tuples of (current, baseline) for entries where
        the process has changed.
        """
        current_by_key = {e.key(): e for e in current}
        baseline_by_key = {e.key(): e for e in baseline}

        current_keys = set(current_by_key.keys())
        baseline_keys = set(baseline_by_key.keys())

        new_keys = current_keys - baseline_keys
        removed_keys = baseline_keys - current_keys
        common_keys = current_keys & baseline_keys

        new_entries = [current_by_key[k] for k in new_keys]
        removed_entries = [baseline_by_key[k] for k in removed_keys]

        changed_entries: list[tuple[BaselineEntry, BaselineEntry]] = []
        for key in common_keys:
            curr = current_by_key[key]
            base = baseline_by_key[key]
            if curr.process_names != base.process_names:
                changed_entries.append((curr, base))

        return new_entries, removed_entries, changed_entries


class DiffFormatter:
    """Formats baseline diff output."""

    def format(
        self,
        new_entries: list[BaselineEntry],
        removed_entries: list[BaselineEntry],
        changed_entries: list[tuple[BaselineEntry, BaselineEntry]],
    ) -> str:
        """Format diff results for display."""
        if not new_entries and not removed_entries and not changed_entries:
            return f"{Color.GREEN}✓ No changes from baseline.{Color.END}\n"

        lines: list[str] = []
        lines.append(f"{Color.BOLD}Baseline Comparison:{Color.END}")
        lines.append("")

        if new_entries:
            lines.append(f"{Color.RED}NEW listeners (not in baseline):{Color.END}")
            for entry in sorted(new_entries, key=lambda e: e.key()):
                procs = ", ".join(sorted(entry.process_names)) or "?"
                lines.append(
                    f"  {Color.RED}+{Color.END} {entry.protocol:5} {entry.ip}:{entry.port} ({procs})"
                )
            lines.append("")

        if removed_entries:
            lines.append(
                f"{Color.GREEN}REMOVED listeners (no longer present):{Color.END}"
            )
            for entry in sorted(removed_entries, key=lambda e: e.key()):
                procs = ", ".join(sorted(entry.process_names)) or "?"
                lines.append(
                    f"  {Color.GREEN}-{Color.END} {entry.protocol:5} {entry.ip}:{entry.port} ({procs})"
                )
            lines.append("")

        if changed_entries:
            lines.append(
                f"{Color.YELLOW}CHANGED listeners (different process):{Color.END}"
            )
            for curr, base in sorted(changed_entries, key=lambda e: e[0].key()):
                old_procs = ", ".join(sorted(base.process_names)) or "?"
                new_procs = ", ".join(sorted(curr.process_names)) or "?"
                lines.append(
                    f"  {Color.YELLOW}~{Color.END} {curr.protocol:5} {curr.ip}:{curr.port}"
                )
                lines.append(f"      was: {old_procs}")
                lines.append(f"      now: {new_procs}")
            lines.append("")

        summary_parts = []
        if new_entries:
            summary_parts.append(f"{Color.RED}+{len(new_entries)} new{Color.END}")
        if removed_entries:
            summary_parts.append(
                f"{Color.GREEN}-{len(removed_entries)} removed{Color.END}"
            )
        if changed_entries:
            summary_parts.append(
                f"{Color.YELLOW}~{len(changed_entries)} changed{Color.END}"
            )
        lines.append(f"Summary: {', '.join(summary_parts)}")

        return "\n".join(lines)

    def format_json(
        self,
        new_entries: list[BaselineEntry],
        removed_entries: list[BaselineEntry],
        changed_entries: list[tuple[BaselineEntry, BaselineEntry]],
    ) -> str:
        """Format diff results as JSON."""
        import json

        data = {
            "new": [e.to_dict() for e in new_entries],
            "removed": [e.to_dict() for e in removed_entries],
            "changed": [
                {"current": curr.to_dict(), "baseline": base.to_dict()}
                for curr, base in changed_entries
            ],
        }
        return json.dumps(data, indent=2)


# =============================================================================
# Watch Mode
# =============================================================================


class WatchMode:
    """Handles continuous monitoring with periodic refresh."""

    def __init__(
        self,
        scanner: ListenerScanner,
        formatter: OutputFormatter,
        listener_filter: ListenerFilter,
        interval: float = 2.0,
    ):
        self.scanner = scanner
        self.formatter = formatter
        self.listener_filter = listener_filter
        self.interval = interval
        self._running = True

    def run(self) -> None:
        """Run the watch loop until interrupted."""
        import signal
        import time

        # Set up signal handler for clean exit
        signal.signal(signal.SIGINT, self._handle_signal)
        signal.signal(signal.SIGTERM, self._handle_signal)

        try:
            while self._running:
                self._refresh()
                time.sleep(self.interval)
        except KeyboardInterrupt:
            pass
        finally:
            print(f"\n{Color.END}Watch mode stopped.")

    def _handle_signal(self, signum: int, frame: object) -> None:
        """Handle interrupt signals gracefully."""
        self._running = False

    def _refresh(self) -> None:
        """Clear screen and display current state."""
        import time

        # Clear screen (ANSI escape)
        print("\033[2J\033[H", end="")

        # Print timestamp
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        print(f"{Color.HEADER}Network Listeners - {timestamp}{Color.END}")
        print(f"{Color.HEADER}(Press Ctrl+C to stop){Color.END}\n")

        # Scan and display
        listeners = self.scanner.scan()
        listeners = self.listener_filter.apply(listeners)
        output = self.formatter.format(listeners)
        print(output)


# =============================================================================
# CLI
# =============================================================================


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Display listening network sockets with their owning processes.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                          # Show all listeners (colorized table)
  %(prog)s --all                    # Show LISTEN + ESTABLISHED connections
  %(prog)s --compact                # Compact: aggregate duplicate workers
  %(prog)s --show-user              # Show user/owner column
  %(prog)s --show-unit              # Show systemd unit column
  %(prog)s -cu                      # Compact + user column
  %(prog)s -cU                      # Compact + systemd unit column
  %(prog)s --sort public            # Sort with public/exposed first
  %(prog)s --sort local             # Sort with local-only first
  %(prog)s --sort port              # Sort by port number
  %(prog)s --port-range 1-1024      # Filter by privileged port range
  %(prog)s --privileged             # Show only privileged ports (< 1024)
  %(prog)s --json                   # Output as JSON
  %(prog)s --csv                    # Output as CSV
  %(prog)s --prometheus             # Output as Prometheus metrics
  %(prog)s --port 80,443            # Filter by port
  %(prog)s --proto tcp              # Filter by protocol
  %(prog)s --process nginx          # Filter by process name
  %(prog)s --exposed                # Show only world-accessible listeners
  %(prog)s --local                  # Show only local-only listeners
  %(prog)s --watch                  # Continuously monitor (refresh every 2s)
  %(prog)s --watch 5                # Monitor with 5 second interval
  %(prog)s --audit 22,80,443        # Audit: warn on unexpected ports
  %(prog)s --audit-exposed 80,443   # Audit: warn on unexpected exposed ports
  %(prog)s --save-baseline state.json  # Save current state as baseline
  %(prog)s --diff state.json        # Compare against baseline, show changes

Note: Must run as root to see process information for all listeners.
        """,
    )

    # Output format
    format_group = parser.add_mutually_exclusive_group()
    format_group.add_argument("--json", action="store_true", help="Output as JSON")
    format_group.add_argument("--csv", action="store_true", help="Output as CSV")
    format_group.add_argument(
        "--prometheus",
        action="store_true",
        help="Output as Prometheus metrics (for node_exporter textfile collector)",
    )

    # Filtering options
    parser.add_argument(
        "--port",
        "-p",
        type=str,
        help="Filter by port(s), comma-separated (e.g., 80,443)",
    )
    parser.add_argument(
        "--port-range",
        "-r",
        type=str,
        help="Filter by port range(s), comma-separated (e.g., 1-1024,8000-9000)",
    )
    parser.add_argument(
        "--privileged", action="store_true", help="Show only privileged ports (< 1024)"
    )
    parser.add_argument(
        "--proto",
        type=str,
        help="Filter by protocol(s): tcp, udp, tcp6, udp6 (comma-separated)",
    )
    parser.add_argument(
        "--process", "-P", type=str, help="Filter by process name (regex)"
    )

    exposure_group = parser.add_mutually_exclusive_group()
    exposure_group.add_argument(
        "--exposed",
        "-e",
        action="store_true",
        help="Show only world-accessible listeners",
    )
    exposure_group.add_argument(
        "--local",
        "-l",
        action="store_true",
        help="Show only local-only listeners",
    )

    ip_version_group = parser.add_mutually_exclusive_group()
    ip_version_group.add_argument(
        "--ipv4", "-4", action="store_true", help="Show only IPv4 listeners"
    )
    ip_version_group.add_argument(
        "--ipv6", "-6", action="store_true", help="Show only IPv6 listeners"
    )

    # Display options
    parser.add_argument(
        "--all",
        "-a",
        action="store_true",
        help="Show all connections (LISTEN + ESTABLISHED), not just listeners",
    )
    parser.add_argument(
        "--compact",
        "-c",
        action="store_true",
        help="Compact mode: aggregate duplicate worker processes (e.g., 24 nginx workers → '(24x) nginx: worker')",
    )
    parser.add_argument(
        "--first-pid",
        action="store_true",
        help="Show only the first PID for each listener",
    )
    parser.add_argument(
        "--show-user",
        "-u",
        action="store_true",
        help="Show the user/owner column for each process",
    )
    parser.add_argument(
        "--show-unit",
        "-U",
        action="store_true",
        help="Show the systemd unit name for each process",
    )
    parser.add_argument(
        "--no-color", action="store_true", help="Disable colorized output"
    )
    parser.add_argument(
        "--sort",
        "-s",
        type=str,
        choices=["pid", "local", "public", "port"],
        default="pid",
        help="Sort order: pid (default), local (local-first), public (public-first), port (by port number)",
    )

    # Watch mode
    parser.add_argument(
        "--watch",
        "-w",
        nargs="?",
        const=2.0,
        type=float,
        metavar="SECONDS",
        help="Continuously monitor listeners (default: 2 second refresh)",
    )

    # Security audit options
    parser.add_argument(
        "--audit",
        type=str,
        metavar="PORTS",
        help="Audit mode: list of allowed ports (comma-separated). Warns on unexpected ports.",
    )
    parser.add_argument(
        "--audit-exposed",
        type=str,
        metavar="PORTS",
        help="Audit mode: list of allowed exposed ports (comma-separated). Warns on unexpected exposed ports.",
    )
    parser.add_argument(
        "--audit-processes",
        type=str,
        metavar="NAMES",
        help="Audit mode: list of allowed process names (comma-separated).",
    )
    parser.add_argument(
        "--audit-exit-code",
        action="store_true",
        help="Exit with code 1 if audit violations found (useful for CI/scripts)",
    )

    # Baseline/diff options
    parser.add_argument(
        "--save-baseline",
        type=str,
        metavar="FILE",
        help="Save current listener state to a baseline file (JSON)",
    )
    parser.add_argument(
        "--diff",
        type=str,
        metavar="FILE",
        help="Compare current state against a baseline file and show differences",
    )
    parser.add_argument(
        "--diff-exit-code",
        action="store_true",
        help="Exit with code 1 if differences found (useful for CI/scripts)",
    )

    return parser.parse_args()


def build_filter(args: argparse.Namespace) -> ListenerFilter:
    """Build a ListenerFilter from command line arguments."""
    ports = None
    if args.port:
        ports = {int(p.strip()) for p in args.port.split(",")}

    port_ranges = None
    if args.port_range:
        port_ranges = []
        for spec in args.port_range.split(","):
            try:
                port_ranges.append(PortRange.parse(spec))
            except ValueError as e:
                print(f"Warning: Invalid port range '{spec}': {e}", file=sys.stderr)

    protocols = None
    if args.proto:
        proto_names = [p.strip().lower() for p in args.proto.split(",")]
        protocols = set()
        for name in proto_names:
            try:
                protocols.add(Protocol(name))
            except ValueError:
                print(f"Warning: Unknown protocol '{name}'", file=sys.stderr)

    process_pattern = None
    if args.process:
        try:
            process_pattern = re.compile(args.process, re.IGNORECASE)
        except re.error as e:
            print(f"Warning: Invalid regex '{args.process}': {e}", file=sys.stderr)

    local_only = None
    if args.exposed:
        local_only = False
    elif args.local:
        local_only = True

    return ListenerFilter(
        ports=ports,
        port_ranges=port_ranges,
        protocols=protocols,
        process_pattern=process_pattern,
        local_only=local_only,
        ipv4_only=args.ipv4,
        ipv6_only=args.ipv6,
        privileged_only=args.privileged,
    )


def build_auditor(args: argparse.Namespace) -> SecurityAuditor | None:
    """Build a SecurityAuditor from command line arguments if audit mode enabled."""
    allowed_ports = None
    allowed_exposed_ports = None
    allowed_processes = None

    if args.audit:
        allowed_ports = {int(p.strip()) for p in args.audit.split(",")}

    if args.audit_exposed:
        allowed_exposed_ports = {int(p.strip()) for p in args.audit_exposed.split(",")}

    if args.audit_processes:
        allowed_processes = {p.strip() for p in args.audit_processes.split(",")}

    if (
        allowed_ports is not None
        or allowed_exposed_ports is not None
        or allowed_processes is not None
    ):
        return SecurityAuditor(
            allowed_ports=allowed_ports,
            allowed_exposed_ports=allowed_exposed_ports,
            allowed_processes=allowed_processes,
        )

    return None


def main() -> int:
    """Main entry point."""
    args = parse_args()

    # Disable colors if requested or if not a TTY
    if args.no_color or not sys.stdout.isatty():
        Color.disable()

    # Build components
    scanner = ListenerScanner(include_all=getattr(args, "all", False))
    listener_filter = build_filter(args)

    # Choose formatter
    sort_mode = SortMode(args.sort)
    if args.json:
        formatter: OutputFormatter = JsonFormatter()
    elif args.csv:
        formatter = CsvFormatter()
    elif args.prometheus:
        formatter = PrometheusFormatter()
    else:
        formatter = TableFormatter(
            show_all_pids=not args.first_pid,
            compact=args.compact,
            show_user=args.show_user,
            show_unit=args.show_unit,
            show_all_connections=getattr(args, "all", False),
            sort_mode=sort_mode,
        )

    # Watch mode - continuous monitoring
    if args.watch is not None:
        watch = WatchMode(
            scanner=scanner,
            formatter=formatter,
            listener_filter=listener_filter,
            interval=args.watch,
        )
        watch.run()
        return 0

    # Normal scan
    listeners = scanner.scan()
    listeners = listener_filter.apply(listeners)

    # Save baseline mode
    if args.save_baseline:
        baseline_entries = BaselineManager.create_baseline(listeners)
        BaselineManager.save_baseline(baseline_entries, Path(args.save_baseline))
        print(
            f"Baseline saved to {args.save_baseline} ({len(baseline_entries)} entries)"
        )
        return 0

    # Diff mode
    if args.diff:
        import json

        try:
            baseline_entries = BaselineManager.load_baseline(Path(args.diff))
        except (FileNotFoundError, json.JSONDecodeError) as e:
            print(f"Error loading baseline: {e}", file=sys.stderr)
            return 1

        current_entries = BaselineManager.create_baseline(listeners)
        new_entries, removed_entries, changed_entries = BaselineManager.compare(
            current_entries, baseline_entries
        )

        diff_formatter = DiffFormatter()
        if args.json:
            print(
                diff_formatter.format_json(
                    new_entries, removed_entries, changed_entries
                )
            )
        else:
            print(diff_formatter.format(new_entries, removed_entries, changed_entries))

        if args.diff_exit_code and (new_entries or removed_entries or changed_entries):
            return 1
        return 0

    # Audit mode
    auditor = build_auditor(args)
    if auditor:
        violations = auditor.audit(listeners)
        audit_formatter = AuditFormatter()

        if args.json:
            print(audit_formatter.format_json(violations))
        else:
            print(audit_formatter.format(violations))

        if args.audit_exit_code and violations:
            return 1
        return 0

    # Normal output
    output = formatter.format(listeners)
    print(output)

    return 0


if __name__ == "__main__":
    sys.exit(main())
