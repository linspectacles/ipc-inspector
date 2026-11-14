#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspection Suite
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import grp
import os
import pwd
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

MODES = ("pipes", "fifos", "unix", "posix", "sysv")
MODE_TITLES = {
    "pipes": "Pipes",
    "fifos": "FIFOs",
    "unix": "Unix Sockets",
    "posix": "POSIX Queues",
    "sysv": "SysV IPC",
}

_SOCKET_RE = re.compile(r"^socket:\[(\d+)\]$")
_PIPE_RE = re.compile(r"^pipe:\[(\d+)\]$")
_MQ_INFO_RE = re.compile(
    r"QSIZE:\s*(?P<qsize>\d+)\s+NOTIFY:\s*(?P<notify>-?\d+)\s+SIGNO:\s*(?P<signo>-?\d+)\s+NOTIFY_PID:\s*(?P<pid>-?\d+)"
)


def _user(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OSError):
        return str(uid)


def _group(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except (KeyError, OSError):
        return str(gid)


def _mode_text(mode: int) -> str:
    return format(stat.S_IMODE(mode), "04o")


def _ns_handle(path: Path) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return "Unavailable"


@dataclass(frozen=True)
class ProcessFDRef:
    pid: int
    process: str
    uid: int
    user: str
    fd: int
    access: str = "Unknown"


@dataclass
class PipeRecord:
    device_id: int
    inode: int
    owner_uid: int
    owner: str
    group_gid: int
    group: str
    mode: str
    refs: list[ProcessFDRef] = field(default_factory=list)

    @property
    def handle(self) -> str:
        return f"pipe:[{self.inode}]"

    @property
    def readers(self) -> int:
        return sum(1 for r in self.refs if r.access == "Read")

    @property
    def writers(self) -> int:
        return sum(1 for r in self.refs if r.access == "Write")

    @property
    def readwrite(self) -> int:
        return sum(1 for r in self.refs if r.access == "Read/Write")

    @property
    def processes(self) -> int:
        return len({r.pid for r in self.refs})

    @property
    def references(self) -> int:
        return len(self.refs)

    @property
    def key(self) -> tuple[int, int]:
        return (self.device_id, self.inode)


@dataclass
class FIFORecord:
    path: str
    device_id: int
    inode: int
    owner_uid: int
    owner: str
    group_gid: int
    group: str
    mode: str
    hard_links: int
    deleted: bool
    filesystem_seen: bool = False
    paths: list[str] = field(default_factory=list)
    refs: list[ProcessFDRef] = field(default_factory=list)

    @property
    def readers(self) -> int:
        return sum(1 for r in self.refs if r.access == "Read")

    @property
    def writers(self) -> int:
        return sum(1 for r in self.refs if r.access == "Write")

    @property
    def readwrite(self) -> int:
        return sum(1 for r in self.refs if r.access == "Read/Write")

    @property
    def processes(self) -> int:
        return len({r.pid for r in self.refs})

    @property
    def references(self) -> int:
        return len(self.refs)

    @property
    def discovery(self) -> str:
        if self.refs and self.filesystem_seen:
            return "Active + Filesystem"
        if self.refs:
            return "Active"
        if self.filesystem_seen:
            return "Dormant"
        return "Unknown"

    @property
    def key(self) -> tuple[int, int]:
        return (self.device_id, self.inode)


@dataclass
class UnixSocketRecord:
    name: str
    address_kind: str
    socket_type: str
    state: str
    inode: int
    refcount: int
    protocol: int
    flags: int
    raw_type: str
    raw_state: str
    refs: list[ProcessFDRef] = field(default_factory=list)

    @property
    def processes(self) -> int:
        return len({r.pid for r in self.refs})

    @property
    def visible_fds(self) -> int:
        return len(self.refs)

    @property
    def key(self) -> int:
        return self.inode


@dataclass
class PosixQueueRecord:
    name: str
    path: str
    owner_uid: int
    owner: str
    group_gid: int
    group: str
    mode: str
    current_messages: int | None
    max_messages: int | None
    message_size: int | None
    flags: int | None
    attr_status: str
    qsize_bytes: int | None = None
    notification_method: str = "Unavailable"
    notification_signal: int | None = None
    notification_pid: int | None = None

    @property
    def key(self) -> str:
        return self.name


@dataclass
class SysVIPCRecord:
    ipc_type: str
    object_id: int
    key_value: int
    permissions: str
    uid: int
    user: str
    gid: int
    group: str
    cuid: int | None
    creator_user: str
    cgid: int | None
    creator_group: str
    fields: dict[str, int | str]

    @property
    def key(self) -> tuple[str, int]:
        return (self.ipc_type, self.object_id)

    @property
    def summary(self) -> str:
        f = self.fields
        if self.ipc_type == "Shared Memory":
            size = int(f.get("size", 0) or 0)
            nattch = int(f.get("nattch", 0) or 0)
            return f"{size} bytes; {nattch} attached"
        if self.ipc_type == "Semaphore Set":
            return f"{int(f.get('nsems', 0) or 0)} semaphores"
        cbytes = int(f.get("cbytes", 0) or 0)
        qnum = int(f.get("qnum", 0) or 0)
        return f"{qnum} messages; {cbytes} bytes"


@dataclass
class IPCSnapshot:
    mode: str
    generation: int
    acquired_at: datetime
    records: list[Any]
    source_status: str = "ok"
    source_message: str = ""
    counters: dict[str, int] = field(default_factory=dict)
    ipc_namespace: str = "Unavailable"
    net_namespace: str = "Unavailable"
    context: dict[str, Any] = field(default_factory=dict)


class _MqAttr(ctypes.Structure):
    _fields_ = [
        ("mq_flags", ctypes.c_long),
        ("mq_maxmsg", ctypes.c_long),
        ("mq_msgsize", ctypes.c_long),
        ("mq_curmsgs", ctypes.c_long),
        ("_reserved", ctypes.c_long * 4),
    ]


class _StatFS(ctypes.Structure):
    # We only need the initial f_type field; over-allocate the remainder safely.
    _fields_ = [("f_type", ctypes.c_long), ("_rest", ctypes.c_long * 31)]


class PosixMQAdapter:
    MQUEUE_MAGIC = 0x19800202

    def __init__(self):
        libname = ctypes.util.find_library("rt") or ctypes.util.find_library("c")
        self.lib = ctypes.CDLL(libname or None, use_errno=True)
        self.lib.mq_open.restype = ctypes.c_int
        self.lib.mq_getattr.argtypes = [ctypes.c_int, ctypes.POINTER(_MqAttr)]
        self.lib.mq_getattr.restype = ctypes.c_int
        self.lib.mq_close.argtypes = [ctypes.c_int]
        self.lib.mq_close.restype = ctypes.c_int
        self.lib.statfs.argtypes = [ctypes.c_char_p, ctypes.POINTER(_StatFS)]
        self.lib.statfs.restype = ctypes.c_int

    def is_mqueue_mount(self, path: Path) -> bool:
        buf = _StatFS()
        rc = self.lib.statfs(os.fsencode(str(path)), ctypes.byref(buf))
        if rc != 0:
            return False
        return int(buf.f_type) == self.MQUEUE_MAGIC

    def getattr(self, name: str) -> tuple[dict[str, int] | None, str]:
        qname = name if name.startswith("/") else "/" + name
        # O_RDONLY|O_NONBLOCK is inspection only; no messages are consumed.
        ctypes.set_errno(0)
        mqd = self.lib.mq_open(os.fsencode(qname), int(os.O_RDONLY | os.O_NONBLOCK))
        if mqd < 0:
            err = ctypes.get_errno()
            if err in (errno.EACCES, errno.EPERM):
                return None, "access-denied"
            if err == errno.ENOENT:
                return None, "vanished"
            return None, f"read-error:{err}"
        try:
            attr = _MqAttr()
            ctypes.set_errno(0)
            if self.lib.mq_getattr(mqd, ctypes.byref(attr)) != 0:
                err = ctypes.get_errno()
                return None, f"read-error:{err}"
            return {
                "flags": int(attr.mq_flags),
                "maxmsg": int(attr.mq_maxmsg),
                "msgsize": int(attr.mq_msgsize),
                "curmsgs": int(attr.mq_curmsgs),
            }, "ok"
        finally:
            self.lib.mq_close(mqd)


class IPCProvider:
    """Read-only Linux IPC collector with injectable procfs/mqueue roots."""

    def __init__(
        self,
        proc_root: str | Path = "/proc",
        mqueue_root: str | Path = "/dev/mqueue",
        mq_adapter: PosixMQAdapter | None = None,
    ):
        self.proc_root = Path(proc_root)
        self.mqueue_root = Path(mqueue_root)
        self.mq_adapter = mq_adapter or PosixMQAdapter()
        self._generation = {mode: 0 for mode in MODES}

    def _next_generation(self, mode: str) -> int:
        self._generation[mode] += 1
        return self._generation[mode]

    def _process_identity(self, pid: int) -> tuple[str, int, str]:
        p = self.proc_root / str(pid)
        comm = (p / "comm").read_text(encoding="utf-8", errors="replace").rstrip("\n")
        status = (p / "status").read_text(encoding="utf-8", errors="replace")
        uid = None
        for line in status.splitlines():
            if line.startswith("Uid:"):
                bits = line.split()
                if len(bits) >= 2:
                    uid = int(bits[1])
                break
        if uid is None:
            raise ValueError("Uid field unavailable")
        return comm, uid, _user(uid)

    @staticmethod
    def _fd_access(fdinfo_text: str) -> str:
        flags_value = None
        for line in fdinfo_text.splitlines():
            if line.startswith("flags:"):
                raw = line.split(":", 1)[1].strip()
                try:
                    flags_value = int(raw, 8)
                except ValueError:
                    pass
                break
        if flags_value is None:
            return "Unknown"
        acc = flags_value & os.O_ACCMODE
        if acc == os.O_RDONLY:
            return "Read"
        if acc == os.O_WRONLY:
            return "Write"
        if acc == os.O_RDWR:
            return "Read/Write"
        return "Unknown"

    def _iter_process_fds(self):
        counters = {"pid_entries_seen": 0, "inaccessible_processes": 0, "vanished_processes": 0, "fd_inaccessible": 0, "fd_races": 0}
        try:
            entries = sorted((e for e in os.scandir(self.proc_root) if e.name.isdigit()), key=lambda e: int(e.name))
        except OSError:
            return
        for entry in entries:
            pid = int(entry.name)
            counters["pid_entries_seen"] += 1
            try:
                process, uid, user = self._process_identity(pid)
                fd_dir = self.proc_root / str(pid) / "fd"
                fds = list(os.scandir(fd_dir))
            except FileNotFoundError:
                counters["vanished_processes"] += 1
                continue
            except PermissionError:
                counters["inaccessible_processes"] += 1
                continue
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EPERM):
                    counters["inaccessible_processes"] += 1
                else:
                    counters["vanished_processes"] += 1
                continue
            for fdent in fds:
                try:
                    fdnum = int(fdent.name)
                except ValueError:
                    continue
                fdpath = self.proc_root / str(pid) / "fd" / fdent.name
                try:
                    link = os.readlink(fdpath)
                    st = os.stat(fdpath)
                    try:
                        fdinfo = (self.proc_root / str(pid) / "fdinfo" / fdent.name).read_text(encoding="utf-8", errors="replace")
                        access = self._fd_access(fdinfo)
                    except OSError:
                        access = "Unknown"
                except (FileNotFoundError, ProcessLookupError):
                    counters["fd_races"] += 1
                    continue
                except PermissionError:
                    counters["fd_inaccessible"] += 1
                    continue
                except OSError:
                    counters["fd_races"] += 1
                    continue
                yield pid, process, uid, user, fdnum, link, st, access, counters

    def scan_pipes(self) -> IPCSnapshot:
        """Inventory active anonymous pipes discoverable through accessible process FDs."""
        generation = self._next_generation("pipes")
        by_key: dict[tuple[int, int], PipeRecord] = {}
        counters: dict[str, int] = {
            "pid_entries_seen": 0, "inaccessible_processes": 0,
            "vanished_processes": 0, "fd_inaccessible": 0, "fd_races": 0,
        }
        iterator = self._iter_process_fds()
        if iterator is not None:
            for pid, process, uid, user, fdnum, link, st, access, live_counters in iterator:
                counters = dict(live_counters)
                match = _PIPE_RE.match(link)
                if not match or not stat.S_ISFIFO(st.st_mode):
                    continue
                key = (int(st.st_dev), int(st.st_ino))
                rec = by_key.get(key)
                if rec is None:
                    rec = PipeRecord(
                        device_id=int(st.st_dev), inode=int(st.st_ino),
                        owner_uid=int(st.st_uid), owner=_user(int(st.st_uid)),
                        group_gid=int(st.st_gid), group=_group(int(st.st_gid)),
                        mode=_mode_text(st.st_mode),
                    )
                    by_key[key] = rec
                rec.refs.append(ProcessFDRef(pid, process, uid, user, fdnum, access))
        records = sorted(by_key.values(), key=lambda r: (r.inode, r.device_id))
        return IPCSnapshot(
            mode="pipes", generation=generation, acquired_at=datetime.now().astimezone(), records=records,
            counters=counters,
            ipc_namespace=_ns_handle(self.proc_root / "self" / "ns" / "ipc"),
            net_namespace=_ns_handle(self.proc_root / "self" / "ns" / "net"),
        )

    @staticmethod
    def _scan_fifo_tree(root: Path, recursive: bool) -> tuple[list[tuple[Path, os.stat_result]], dict[str, int], str]:
        """Read-only, symlink-non-following FIFO discovery under an explicit directory.

        Recursive traversal is bounded to the selected directory tree and the root
        device so an IPC inventory cannot silently cross into unrelated mounts.
        """
        counters = {
            "fs_entries_seen": 0, "fs_directories_seen": 0, "fs_fifo_nodes": 0,
            "fs_inaccessible": 0, "fs_vanished": 0, "fs_errors": 0,
            "fs_device_boundaries": 0,
        }
        found: list[tuple[Path, os.stat_result]] = []
        try:
            root_st = os.lstat(root)
        except FileNotFoundError:
            return found, counters, "unavailable"
        except PermissionError:
            return found, counters, "access-denied"
        except OSError:
            return found, counters, "read-error"
        if not stat.S_ISDIR(root_st.st_mode):
            return found, counters, "not-directory"
        root_dev = int(root_st.st_dev)
        stack = [root]
        while stack:
            directory = stack.pop()
            counters["fs_directories_seen"] += 1
            try:
                entries = list(os.scandir(directory))
            except FileNotFoundError:
                counters["fs_vanished"] += 1
                continue
            except PermissionError:
                counters["fs_inaccessible"] += 1
                continue
            except OSError:
                counters["fs_errors"] += 1
                continue
            for entry in entries:
                path = Path(entry.path)
                counters["fs_entries_seen"] += 1
                try:
                    st = os.lstat(path)
                except FileNotFoundError:
                    counters["fs_vanished"] += 1
                    continue
                except PermissionError:
                    counters["fs_inaccessible"] += 1
                    continue
                except OSError:
                    counters["fs_errors"] += 1
                    continue
                if stat.S_ISFIFO(st.st_mode):
                    counters["fs_fifo_nodes"] += 1
                    found.append((path, st))
                    continue
                if recursive and stat.S_ISDIR(st.st_mode):
                    if int(st.st_dev) != root_dev:
                        counters["fs_device_boundaries"] += 1
                        continue
                    stack.append(path)
        return found, counters, "ok"

    def scan_fifos(self, scan_root: str | Path | None = None, recursive: bool = False) -> IPCSnapshot:
        """Inventory active named FIFOs plus an optional explicit filesystem scan."""
        generation = self._next_generation("fifos")
        by_key: dict[tuple[int, int], FIFORecord] = {}
        counters: dict[str, int] = {
            "pid_entries_seen": 0, "inaccessible_processes": 0,
            "vanished_processes": 0, "fd_inaccessible": 0, "fd_races": 0,
            "fs_entries_seen": 0, "fs_directories_seen": 0, "fs_fifo_nodes": 0,
            "fs_inaccessible": 0, "fs_vanished": 0, "fs_errors": 0,
            "fs_device_boundaries": 0,
        }
        iterator = self._iter_process_fds()
        if iterator is not None:
            for pid, process, uid, user, fdnum, link, st, access, live_counters in iterator:
                for name, value in live_counters.items():
                    counters[name] = value
                if not stat.S_ISFIFO(st.st_mode) or _PIPE_RE.match(link):
                    continue
                deleted = link.endswith(" (deleted)")
                display_path = link[:-10] if deleted else link
                if not display_path or display_path.startswith("pipe:"):
                    continue
                key = (int(st.st_dev), int(st.st_ino))
                rec = by_key.get(key)
                if rec is None:
                    rec = FIFORecord(
                        path=display_path, device_id=int(st.st_dev), inode=int(st.st_ino),
                        owner_uid=int(st.st_uid), owner=_user(int(st.st_uid)),
                        group_gid=int(st.st_gid), group=_group(int(st.st_gid)),
                        mode=_mode_text(st.st_mode), hard_links=int(st.st_nlink),
                        deleted=deleted, paths=[display_path],
                    )
                    by_key[key] = rec
                else:
                    if display_path not in rec.paths:
                        rec.paths.append(display_path)
                    if deleted:
                        rec.deleted = True
                rec.refs.append(ProcessFDRef(pid, process, uid, user, fdnum, access))

        context: dict[str, Any] = {
            "filesystem_scan": False, "fifo_scan_root": None,
            "fifo_scan_recursive": False, "fifo_scan_status": "not-requested",
        }
        if scan_root is not None:
            root = Path(scan_root)
            context.update({
                "filesystem_scan": True, "fifo_scan_root": str(root),
                "fifo_scan_recursive": bool(recursive),
            })
            found, fs_counters, fs_status = self._scan_fifo_tree(root, bool(recursive))
            counters.update(fs_counters)
            context["fifo_scan_status"] = fs_status
            for path, st in found:
                key = (int(st.st_dev), int(st.st_ino))
                path_text = str(path)
                rec = by_key.get(key)
                if rec is None:
                    rec = FIFORecord(
                        path=path_text, device_id=int(st.st_dev), inode=int(st.st_ino),
                        owner_uid=int(st.st_uid), owner=_user(int(st.st_uid)),
                        group_gid=int(st.st_gid), group=_group(int(st.st_gid)),
                        mode=_mode_text(st.st_mode), hard_links=int(st.st_nlink),
                        deleted=False, filesystem_seen=True, paths=[path_text],
                    )
                    by_key[key] = rec
                else:
                    rec.filesystem_seen = True
                    if path_text not in rec.paths:
                        rec.paths.append(path_text)
                    if not rec.deleted:
                        rec.path = min(rec.paths, key=str.lower)

        for rec in by_key.values():
            rec.paths.sort(key=str.lower)
        records = sorted(by_key.values(), key=lambda r: (r.path.lower(), r.device_id, r.inode))
        return IPCSnapshot(
            mode="fifos", generation=generation, acquired_at=datetime.now().astimezone(), records=records,
            counters=counters,
            ipc_namespace=_ns_handle(self.proc_root / "self" / "ns" / "ipc"),
            net_namespace=_ns_handle(self.proc_root / "self" / "ns" / "net"),
            context=context,
        )

    @staticmethod
    def _socket_type(raw: str) -> str:
        try:
            n = int(raw, 16)
        except ValueError:
            return raw
        return {1: "Stream", 2: "Datagram", 5: "SeqPacket"}.get(n, f"Type {n}")

    @staticmethod
    def _socket_state(raw: str) -> str:
        try:
            n = int(raw, 16)
        except ValueError:
            return raw
        return {1: "Unconnected", 2: "Connecting", 3: "Connected", 4: "Disconnecting"}.get(n, f"State {n}")

    def scan_unix(self) -> IPCSnapshot:
        generation = self._next_generation("unix")
        unix_file = self.proc_root / "net" / "unix"
        try:
            lines = unix_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except FileNotFoundError:
            return IPCSnapshot("unix", generation, datetime.now().astimezone(), [], "unavailable", "/proc/net/unix is unavailable", net_namespace=_ns_handle(self.proc_root / "self" / "ns" / "net"))
        except PermissionError:
            return IPCSnapshot("unix", generation, datetime.now().astimezone(), [], "access-denied", "/proc/net/unix is not readable", net_namespace=_ns_handle(self.proc_root / "self" / "ns" / "net"))

        by_inode: dict[int, UnixSocketRecord] = {}
        malformed = 0
        for line in lines[1:]:
            if not line.strip():
                continue
            parts = line.split(None, 7)
            if len(parts) < 7:
                malformed += 1
                continue
            # Num, RefCount, Protocol, Flags, Type, St, Inode, [Path]
            try:
                refcount = int(parts[1], 16)
                protocol = int(parts[2], 16)
                flags = int(parts[3], 16)
                inode = int(parts[6])
            except ValueError:
                malformed += 1
                continue
            raw_type, raw_state = parts[4], parts[5]
            raw_path = parts[7] if len(parts) >= 8 else ""
            if raw_path.startswith("@"):
                kind = "Abstract"
                name = raw_path
            elif raw_path:
                kind = "Filesystem"
                name = raw_path
            else:
                kind = "Unnamed"
                name = "Unnamed"
            by_inode[inode] = UnixSocketRecord(
                name=name, address_kind=kind,
                socket_type=self._socket_type(raw_type), state=self._socket_state(raw_state),
                inode=inode, refcount=refcount, protocol=protocol, flags=flags,
                raw_type=raw_type, raw_state=raw_state,
            )

        counters = {"malformed_rows": malformed, "pid_entries_seen": 0, "inaccessible_processes": 0, "vanished_processes": 0, "fd_inaccessible": 0, "fd_races": 0}
        iterator = self._iter_process_fds()
        if iterator is not None:
            for pid, process, uid, user, fdnum, link, _st, access, live_counters in iterator:
                counters.update(live_counters)
                match = _SOCKET_RE.match(link)
                if not match:
                    continue
                inode = int(match.group(1))
                rec = by_inode.get(inode)
                if rec is not None:
                    rec.refs.append(ProcessFDRef(pid, process, uid, user, fdnum, access))

        records = sorted(by_inode.values(), key=lambda r: (r.name.lower(), r.inode))
        return IPCSnapshot(
            mode="unix", generation=generation, acquired_at=datetime.now().astimezone(), records=records,
            counters=counters,
            net_namespace=_ns_handle(self.proc_root / "self" / "ns" / "net"),
            ipc_namespace=_ns_handle(self.proc_root / "self" / "ns" / "ipc"),
        )

    def scan_posix(self) -> IPCSnapshot:
        generation = self._next_generation("posix")
        root = self.mqueue_root
        ipc_ns = _ns_handle(self.proc_root / "self" / "ns" / "ipc")
        if not root.exists():
            return IPCSnapshot("posix", generation, datetime.now().astimezone(), [], "unavailable", "POSIX message queue inventory unavailable — mqueue filesystem not mounted.", ipc_namespace=ipc_ns)
        try:
            mounted = self.mq_adapter.is_mqueue_mount(root)
        except Exception:
            mounted = False
        if not mounted:
            return IPCSnapshot("posix", generation, datetime.now().astimezone(), [], "unavailable", "POSIX message queue inventory unavailable — mqueue filesystem not mounted.", ipc_namespace=ipc_ns)

        records: list[PosixQueueRecord] = []
        vanished = access_denied = read_errors = 0
        try:
            entries = sorted(os.scandir(root), key=lambda e: e.name.lower())
        except PermissionError:
            return IPCSnapshot("posix", generation, datetime.now().astimezone(), [], "access-denied", "POSIX message queue directory is not readable.", ipc_namespace=ipc_ns)
        except OSError as exc:
            return IPCSnapshot("posix", generation, datetime.now().astimezone(), [], "read-error", str(exc), ipc_namespace=ipc_ns)

        for entry in entries:
            name = entry.name
            path = root / name
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                vanished += 1
                continue
            except PermissionError:
                access_denied += 1
                continue
            except OSError:
                read_errors += 1
                continue
            attrs, attr_status = self.mq_adapter.getattr(name)
            if attr_status == "vanished":
                vanished += 1
                continue
            if attr_status == "access-denied":
                access_denied += 1
            elif attr_status != "ok":
                read_errors += 1

            qsize = notify = signo = notify_pid = None
            try:
                info = path.read_text(encoding="utf-8", errors="replace").strip()
                m = _MQ_INFO_RE.search(info)
                if m:
                    qsize = int(m.group("qsize")); notify = int(m.group("notify")); signo = int(m.group("signo")); notify_pid = int(m.group("pid"))
            except OSError:
                pass
            if notify_pid in (None, 0) and (signo in (None, 0)):
                notify_method = "None"
            elif notify is None:
                notify_method = "Unavailable"
            else:
                notify_method = f"Kernel code {notify}"
            records.append(PosixQueueRecord(
                name=name, path=str(path), owner_uid=int(st.st_uid), owner=_user(int(st.st_uid)),
                group_gid=int(st.st_gid), group=_group(int(st.st_gid)), mode=_mode_text(st.st_mode),
                current_messages=(attrs or {}).get("curmsgs"), max_messages=(attrs or {}).get("maxmsg"),
                message_size=(attrs or {}).get("msgsize"), flags=(attrs or {}).get("flags"), attr_status=attr_status,
                qsize_bytes=qsize, notification_method=notify_method, notification_signal=signo, notification_pid=notify_pid,
            ))
        return IPCSnapshot(
            mode="posix", generation=generation, acquired_at=datetime.now().astimezone(), records=records,
            counters={"vanished": vanished, "access_denied": access_denied, "read_errors": read_errors},
            ipc_namespace=ipc_ns,
        )

    @staticmethod
    def _parse_sysv_file(path: Path, ipc_type: str, id_field: str) -> tuple[list[SysVIPCRecord], int]:
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = [line for line in text.splitlines() if line.strip()]
        if not lines:
            return [], 0
        headers = lines[0].split()
        out: list[SysVIPCRecord] = []
        malformed = 0
        for line in lines[1:]:
            values = line.split()
            if len(values) < len(headers):
                malformed += 1
                continue
            raw = dict(zip(headers, values))
            try:
                object_id = int(raw[id_field], 0)
                key_value = int(raw.get("key", "0"), 0)
                uid = int(raw.get("uid", "0"), 0)
                gid = int(raw.get("gid", "0"), 0)
                cuid = int(raw["cuid"], 0) if "cuid" in raw else None
                cgid = int(raw["cgid"], 0) if "cgid" in raw else None
            except (KeyError, ValueError):
                malformed += 1
                continue
            perms_raw = raw.get("perms", "")
            # /proc/sysvipc presents permissions as octal-looking digits without prefix.
            permissions = perms_raw if perms_raw else "Unavailable"
            fields: dict[str, int | str] = {}
            for key, value in raw.items():
                if key in {"key", id_field, "uid", "gid", "cuid", "cgid", "perms"}:
                    continue
                try:
                    fields[key] = int(value, 0)
                except ValueError:
                    fields[key] = value
            out.append(SysVIPCRecord(
                ipc_type=ipc_type, object_id=object_id, key_value=key_value, permissions=permissions,
                uid=uid, user=_user(uid), gid=gid, group=_group(gid),
                cuid=cuid, creator_user=_user(cuid) if cuid is not None else "Unavailable",
                cgid=cgid, creator_group=_group(cgid) if cgid is not None else "Unavailable",
                fields=fields,
            ))
        return out, malformed

    def scan_sysv(self) -> IPCSnapshot:
        generation = self._next_generation("sysv")
        specs = (
            ("shm", "Shared Memory", "shmid"),
            ("sem", "Semaphore Set", "semid"),
            ("msg", "Message Queue", "msqid"),
        )
        records: list[SysVIPCRecord] = []
        malformed = unavailable = access_denied = 0
        for filename, ipc_type, id_field in specs:
            path = self.proc_root / "sysvipc" / filename
            try:
                found, bad = self._parse_sysv_file(path, ipc_type, id_field)
                records.extend(found); malformed += bad
            except FileNotFoundError:
                unavailable += 1
            except PermissionError:
                access_denied += 1
            except OSError:
                unavailable += 1
        status = "ok"
        msg = ""
        if unavailable == len(specs):
            status = "unavailable"; msg = "/proc/sysvipc is unavailable in the current IPC namespace/view."
        elif access_denied == len(specs):
            status = "access-denied"; msg = "/proc/sysvipc is not readable."
        records.sort(key=lambda r: (r.ipc_type.lower(), r.object_id))
        return IPCSnapshot(
            mode="sysv", generation=generation, acquired_at=datetime.now().astimezone(), records=records,
            source_status=status, source_message=msg,
            counters={"malformed_rows": malformed, "unavailable_sources": unavailable, "access_denied_sources": access_denied},
            ipc_namespace=_ns_handle(self.proc_root / "self" / "ns" / "ipc"),
        )

    def scan(
        self, mode: str, *,
        fifo_scan_root: str | Path | None = None,
        fifo_recursive: bool = False,
    ) -> IPCSnapshot:
        if mode == "pipes": return self.scan_pipes()
        if mode == "fifos": return self.scan_fifos(fifo_scan_root, fifo_recursive)
        if mode == "unix": return self.scan_unix()
        if mode == "posix": return self.scan_posix()
        if mode == "sysv": return self.scan_sysv()
        raise ValueError(f"Unknown IPC inventory: {mode}")
