#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspection Suite
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt6.QtCore import QSettings, Qt, QUrl
from PyQt6.QtGui import QColor, QFont, QKeySequence, QPixmap, QShortcut, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QComboBox, QDialog,
    QDialogButtonBox, QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPushButton, QSplitter, QTabWidget, QTableWidget,
    QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
)

from ._support import (
    ColumnVisibilityController, MetadataHighlighter, STANDALONE_STYLESHEET,
    apply_metadata_font, export_records_dialog, metadata_font_qss,
)
from .ipc_data import (
    FIFORecord, IPCProvider, IPCSnapshot, MODE_TITLES, MODES, PipeRecord,
    PosixQueueRecord, SysVIPCRecord, UnixSocketRecord,
)

APPLET_ID = "linspectacles-ipc-inspector"
APPLET_NAME = "IPC Inspector"
APPLET_VERSION = "0.0.13"
APPLET_AUTHOR = "brunonlinespace"
APPLET_EDITOR = "brunonlinespace"

COLUMNS = {
    "pipes": [
        ("handle", "Handle", 180, "left", True),
        ("inode", "Inode", 120, "right", True),
        ("readers", "Readers", 90, "right", True),
        ("writers", "Writers", 90, "right", True),
        ("processes", "Processes", 90, "right", True),
        ("references", "References", 100, "right", True),
        ("readwrite", "Read/Write", 95, "right", False),
        ("owner", "Owner", 120, "left", False),
        ("group", "Group", 120, "left", False),
        ("mode", "Mode", 90, "right", False),
    ],
    "fifos": [
        ("path", "Path", 280, "left", True),
        ("discovery", "Discovery", 135, "left", True),
        ("inode", "Inode", 120, "right", True),
        ("readers", "Readers", 90, "right", True),
        ("writers", "Writers", 90, "right", True),
        ("processes", "Processes", 90, "right", True),
        ("references", "References", 100, "right", True),
        ("readwrite", "Read/Write", 95, "right", False),
        ("owner", "Owner", 120, "left", False),
        ("group", "Group", 120, "left", False),
        ("mode", "Mode", 90, "right", False),
        ("deleted", "Deleted", 90, "left", False),
    ],
    "unix": [
        ("name", "Name / Path", 290, "left", True),
        ("socket_type", "Type", 100, "left", True),
        ("state", "State", 110, "left", True),
        ("inode", "Inode", 120, "right", True),
        ("processes", "Processes", 90, "right", True),
        ("references", "References", 100, "right", True),
        ("address_kind", "Address Kind", 115, "left", False),
        ("flags", "Flags", 110, "right", False),
        ("protocol", "Protocol", 90, "right", False),
        ("visible_fds", "Visible FDs", 95, "right", False),
    ],
    "posix": [
        ("name", "Name", 220, "left", True),
        ("current_messages", "Messages", 100, "right", True),
        ("max_messages", "Max Messages", 110, "right", True),
        ("message_size", "Message Size", 110, "right", True),
        ("owner", "Owner", 130, "left", True),
        ("mode", "Mode", 90, "right", True),
        ("group", "Group", 120, "left", False),
        ("flags", "Flags", 100, "right", False),
        ("attr_status", "Attribute State", 120, "left", False),
        ("qsize_bytes", "Current Payload Bytes", 145, "right", False),
        ("notification_method", "Notification", 140, "left", False),
    ],
    "sysv": [
        ("ipc_type", "Type", 135, "left", True),
        ("object_id", "ID", 100, "right", True),
        ("key", "Key", 120, "right", True),
        ("owner", "Owner", 130, "left", True),
        ("permissions", "Permissions", 105, "right", True),
        ("summary", "Summary", 240, "left", True),
        ("uid", "UID", 90, "right", False),
        ("group", "Group", 120, "left", False),
        ("gid", "GID", 90, "right", False),
        ("creator_user", "Creator", 120, "left", False),
    ],
}

DEFAULT_SORT = {
    "pipes": ("inode", False),
    "fifos": ("path", False),
    "unix": ("name", False),
    "posix": ("name", False),
    "sysv": ("ipc_type", False),
}


def _fmt(value: Any) -> str:
    if value is None:
        return "Unavailable"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return str(value)


def _display(record: Any) -> dict[str, Any]:
    if isinstance(record, PipeRecord):
        return {
            "handle": record.handle, "inode": record.inode,
            "readers": record.readers, "writers": record.writers,
            "processes": record.processes, "references": record.references,
            "readwrite": record.readwrite, "owner": record.owner,
            "group": record.group, "mode": record.mode,
        }
    if isinstance(record, FIFORecord):
        return {
            "path": record.path, "discovery": record.discovery, "inode": record.inode,
            "readers": record.readers, "writers": record.writers,
            "processes": record.processes, "references": record.references,
            "readwrite": record.readwrite, "owner": record.owner,
            "group": record.group, "mode": record.mode,
            "deleted": record.deleted,
        }
    if isinstance(record, UnixSocketRecord):
        return {
            "name": record.name, "socket_type": record.socket_type,
            "state": record.state, "inode": record.inode,
            "processes": record.processes, "references": record.refcount,
            "address_kind": record.address_kind, "flags": record.flags,
            "protocol": record.protocol, "visible_fds": record.visible_fds,
        }
    if isinstance(record, PosixQueueRecord):
        return {
            "name": record.name, "current_messages": record.current_messages,
            "max_messages": record.max_messages, "message_size": record.message_size,
            "owner": record.owner, "mode": record.mode, "group": record.group,
            "flags": record.flags, "attr_status": record.attr_status,
            "qsize_bytes": record.qsize_bytes,
            "notification_method": record.notification_method,
        }
    if isinstance(record, SysVIPCRecord):
        return {
            "ipc_type": record.ipc_type, "object_id": record.object_id,
            "key": record.key_value, "owner": record.user,
            "permissions": record.permissions, "summary": record.summary,
            "uid": record.uid, "group": record.group, "gid": record.gid,
            "creator_user": record.creator_user,
        }
    return {}


def _record_key(record: Any):
    return record.key


def _source_canvas(owner):
    w = QTextEdit()
    w.setReadOnly(True)
    w.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
    font = getattr(owner, "_metadata_font", None)
    if font is not None:
        w.setFont(font); w.document().setDefaultFont(font); w.setCurrentFont(font)
    font_rule = metadata_font_qss(font) if font is not None else ""
    w.setStyleSheet(
        "QTextEdit { " + font_rule + " background-color:#151719; color:#dcdcdc; border:1px solid #333333; }"
    )
    return w


def _append_source_group(widget, heading_text, lines):
    heading = QTextCharFormat(); heading.setForeground(QColor("#9cdcfe")); heading.setFontWeight(600)
    value = QTextCharFormat(); value.setForeground(QColor("#dcdcdc"))
    cursor = widget.textCursor(); cursor.movePosition(QTextCursor.MoveOperation.End)
    if cursor.position() > 0:
        cursor.insertText("\n", value)
    cursor.insertText(str(heading_text) + "\n", heading)
    for line in lines:
        cursor.insertText("  " + str(line) + "\n", value)
    widget.setTextCursor(cursor)


def _populate_sources(widget, owner):
    widget.clear()
    _append_source_group(widget, "PIPES", [
        "/proc/<pid>/fd/* — active anonymous pipe:[inode] objects and accessible process references.",
        "/proc/<pid>/fdinfo/<fd> — read/write descriptor state where exposed.",
        "/proc/<pid>/comm and /proc/<pid>/status — compact process identity/context used for visible references.",
    ])
    _append_source_group(widget, "FIFOS", [
        "/proc/<pid>/fd/* and /proc/<pid>/fdinfo/<fd> — active named FIFO references.",
        "An explicit bounded Folder Scan may additionally discover dormant FIFO nodes under the selected directory.",
        "Folder scans do not follow symlinks; recursive scans remain on the starting device.",
    ])
    _append_source_group(widget, "UNIX SOCKETS", [
        "/proc/net/unix — Unix-domain socket inventory for the current network namespace.",
        "/proc/<pid>/fd/* — accessible process-reference correlation only.",
    ])
    _append_source_group(widget, "POSIX QUEUES", [
        "/dev/mqueue — POSIX message-queue inventory in the current IPC namespace view.",
        "mq_getattr() — read-only queue attributes where permitted.",
        "If mqueuefs is not mounted, the inventory is reported Unavailable rather than as zero queues.",
    ])
    _append_source_group(widget, "SYSV IPC", [
        "/proc/sysvipc/shm — shared-memory segments.",
        "/proc/sysvipc/sem — semaphore sets.",
        "/proc/sysvipc/msg — message queues.",
        "These procfs views reflect the current IPC namespace.",
    ])
    _append_source_group(widget, "NAMESPACE SCOPE", [
        "/proc/self/ns/ipc and /proc/self/ns/net may be shown only as source-scope provenance.",
        "IPC Inspector never enters another namespace, inventories namespace membership, or builds namespace trees.",
        "Namespace identity and process namespace membership remain the responsibility of Namespace Inspector.",
    ])
    _append_source_group(widget, "BOUNDARIES", [
        "No lsof, ss, netstat, ipcs, ipcrm, nsenter, setns, unshare or subprocess inventory.",
        "No IPC creation/removal, connect, send, receive, resize, permission changes or PolicyKit/root mode.",
        "All acquisition is read-only and bounded to the applet's current process, IPC and network namespace views plus any explicitly selected FIFO folder scan.",
    ])
    cur = widget.textCursor(); cur.movePosition(QTextCursor.MoveOperation.Start); widget.setTextCursor(cur)
    widget.verticalScrollBar().setValue(0)


class IPCOptionsDialog(QDialog):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.setWindowTitle("Options — IPC Inspector")
        self.resize(920, 680)
        root = QVBoxLayout(self)
        tabs = QTabWidget(); root.addWidget(tabs, 1)

        appearance = QWidget(); al = QVBoxLayout(appearance); al.setContentsMargins(12, 12, 12, 12); al.setSpacing(10)
        h = QLabel("Appearance"); f = h.font(); f.setBold(True); h.setFont(f); al.addWidget(h)
        note = QLabel("F3 shows or hides Metadata Details, Ctrl+L toggles Horizontal/Vertical, Ctrl+/ opens Options, and Shift+F5 refreshes only the active IPC inventory.")
        note.setWordWrap(True); al.addWidget(note)
        row = QHBoxLayout(); row.addWidget(QLabel("Metadata layout:")); combo = QComboBox(); combo.addItems(["Horizontal", "Vertical"]); combo.setCurrentText("Vertical" if owner.details_orientation == "vertical" else "Horizontal"); combo.currentTextChanged.connect(lambda t: owner.set_details_orientation(t.lower(), persist=True)); row.addWidget(combo); row.addStretch(1); al.addLayout(row); al.addStretch(1)
        tabs.addTab(appearance, "Appearance")

        sources = QWidget(); sl = QVBoxLayout(sources); sl.setContentsMargins(12, 12, 12, 12); sl.setSpacing(10)
        sh = QLabel("Data Sources"); sf = sh.font(); sf.setBold(True); sh.setFont(sf); sl.addWidget(sh)
        sn = QLabel("IPC objects visible from the applet's current process, IPC and network namespace views, plus an explicitly selected bounded FIFO folder scan. All acquisition is inspection-only.")
        sn.setWordWrap(True); sl.addWidget(sn)
        self.sources_text = _source_canvas(owner); _populate_sources(self.sources_text, owner); sl.addWidget(self.sources_text, 1)
        tabs.addTab(sources, "Sources")

        export_page = QWidget(); el = QVBoxLayout(export_page); el.setContentsMargins(12, 12, 12, 12); el.setSpacing(10)
        eh = QLabel("Export"); ef = eh.font(); ef.setBold(True); eh.setFont(ef); el.addWidget(eh)
        en = QLabel("Export the currently visible rows of the active completed snapshot. Export performs no Refresh, procfs rescan, queue query, or namespace operation."); en.setWordWrap(True); el.addWidget(en); el.addStretch(1)
        er = QHBoxLayout(); er.addStretch(1); eb = QPushButton("Export..."); eb.clicked.connect(owner.export_active_inventory); er.addWidget(eb); el.addLayout(er); tabs.addTab(export_page, "Export")

        about = QWidget(); bl = QVBoxLayout(about); bl.setContentsMargins(24, 20, 24, 18); bl.setSpacing(8)
        icon = QLabel(); icon.setAlignment(Qt.AlignmentFlag.AlignCenter); icon.setFixedSize(112, 112); icon_path = Path(__file__).resolve().parent / "icon.png"
        if icon_path.is_file():
            pix = QPixmap(str(icon_path))
            if not pix.isNull(): icon.setPixmap(pix.scaled(112, 112, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        bl.addWidget(icon, alignment=Qt.AlignmentFlag.AlignHCenter)
        name = QLabel("<h2 style='margin:0'>IPC Inspector</h2>"); name.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(name)
        ver = QLabel(f"Version {APPLET_VERSION}"); ver.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(ver)
        slogan = QLabel("<b>Expose. Explore. Explain.</b>"); slogan.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(slogan)
        desc = QLabel("A read-only LinSpectacles applet for inspecting Linux anonymous pipes, named FIFOs, Unix-domain sockets, POSIX message queues, and SysV IPC objects."); desc.setWordWrap(True); desc.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(desc)
        details = QLabel("<b>Build:</b> Standalone LinSpectacles applet<br><b>Organisation ID:</b> <a href='https://github.com/linspectacles/'>linspectacles</a><br>" + f"<b>Applet ID:</b> {APPLET_ID}"); details.setWordWrap(True); details.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction | Qt.TextInteractionFlag.TextSelectableByMouse); details.setOpenExternalLinks(True); details.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(details)
        cr = QLabel("Copyright © 2026 <a href='https://github.com/brunonlinespace'>brunonlinespace</a>"); cr.setOpenExternalLinks(True); cr.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(cr)
        lic = QLabel("Licensed under GNU GPLv3 or later."); lic.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(lic)
        readme_url = QUrl.fromLocalFile(str(Path(__file__).resolve().parent.parent / "README.md")).toString(); license_url = QUrl.fromLocalFile(str(Path(__file__).resolve().parent.parent / "LICENSE")).toString(); links = QLabel(f"<a href='{readme_url}'>README</a> &nbsp;·&nbsp; <a href='{license_url}'>License</a> &nbsp;·&nbsp; <a href='https://github.com/linspectacles/ipc-inspector'>Repository</a>"); links.setOpenExternalLinks(True); links.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(links); bl.addStretch(1); tabs.addTab(about, "About")

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close); buttons.rejected.connect(self.reject); root.addWidget(buttons)


class IPCInspectorTab(QWidget):
    def __init__(self, parent=None, provider=None):
        super().__init__(parent)
        self.provider = provider or IPCProvider()
        self.settings = QSettings("brunonlinespace", "IPC Inspector")
        self.inventory = str(self.settings.value("inventory", "fifos") or "fifos")
        if self.inventory not in MODES: self.inventory = "fifos"
        self.snapshots: dict[str, IPCSnapshot | None] = {m: None for m in MODES}
        self.runtime = {m: {"search": "", "filter": "", "selected": None, "scroll": 0} for m in MODES}
        self.sort_state = {}
        for inv in MODES:
            dcol, ddesc = DEFAULT_SORT[inv]
            col = str(self.settings.value(f"{inv}/sort_column", dcol) or dcol)
            if col not in {c[0] for c in COLUMNS[inv]}: col = dcol
            desc = str(self.settings.value(f"{inv}/sort_desc", "true" if ddesc else "false")).lower() in {"1", "true", "yes"}
            self.sort_state[inv] = [col, desc]
        self.details_orientation = str(self.settings.value("details_orientation", "horizontal") or "horizontal").lower()
        if self.details_orientation not in {"horizontal", "vertical"}: self.details_orientation = "horizontal"
        self.details_visible = str(self.settings.value("details_visible", "true")).lower() not in {"0", "false", "no"}
        self._metadata_font = QFont("Monospace"); self._text_bg = "#1e1e1e"; self._text_fg = "#dcdcdc"; self._key_color = QColor("#4ec9b0"); self._value_color = QColor("#ce9178"); self._heading_color = QColor("#dcdcdc")
        self._visible_records: list[Any] = []; self._column_callback = None; self._configuring = False; self._refreshing = False
        self.fifo_scan_root: Path | None = None; self.fifo_scan_recursive = False
        self._setup_ui(); self._setup_shortcuts(); self._restore_geometry(); self._activate_inventory(self.inventory, initial=True)

    def _setup_ui(self):
        root = QVBoxLayout(self); root.setContentsMargins(12, 12, 12, 12); root.setSpacing(10)
        top = QHBoxLayout(); self.stats_label = QLabel(f"{MODE_TITLES[self.inventory]}: 0"); f = self.stats_label.font(); f.setBold(True); f.setPointSize(max(f.pointSize(), 11)); self.stats_label.setFont(f); top.addWidget(self.stats_label); top.addStretch(1)
        self.view_label = QLabel("View:"); self.view_label.setStyleSheet("font-weight: 600;"); top.addWidget(self.view_label)
        self.view_combo = QComboBox(); self.view_combo.setMinimumWidth(170)
        for key in MODES: self.view_combo.addItem(MODE_TITLES[key], key)
        self.view_combo.currentIndexChanged.connect(self._view_changed); top.addWidget(self.view_combo)
        self.fifo_folder_btn = QPushButton("Scan Folder..."); self.fifo_folder_btn.setToolTip("Explicitly scan a selected directory for named FIFO nodes."); self.fifo_folder_btn.clicked.connect(self.scan_fifo_folder); top.addWidget(self.fifo_folder_btn)
        self.fifo_clear_btn = QPushButton("Active Only"); self.fifo_clear_btn.setToolTip("Clear the folder scan and return the FIFO inventory to active named FIFOs only."); self.fifo_clear_btn.clicked.connect(self.clear_fifo_folder_scan); top.addWidget(self.fifo_clear_btn)
        self.refresh_btn = QPushButton("Refresh"); self.refresh_btn.clicked.connect(self.refresh_active); top.addWidget(self.refresh_btn)
        self.options_btn = QPushButton("Options..."); self.options_btn.clicked.connect(self.show_options); top.addWidget(self.options_btn); root.addLayout(top)

        filters = QHBoxLayout(); lab = QLabel("Search:"); lab.setStyleSheet("font-weight: 600;"); filters.addWidget(lab)
        self.search = QLineEdit(); self.search.setPlaceholderText("Search current inventory..."); self.search.setMaximumWidth(340); self.search.textChanged.connect(self._on_search); filters.addWidget(self.search)
        self.filter_label = QLabel("State:"); ff = self.filter_label.font(); ff.setBold(True); self.filter_label.setFont(ff); filters.addWidget(self.filter_label)
        self.filter_combo = QComboBox(); self.filter_combo.setMinimumWidth(190); self.filter_combo.currentTextChanged.connect(self._on_filter); filters.addWidget(self.filter_combo)
        self.filter_status = QLabel(""); it = self.filter_status.font(); it.setItalic(True); self.filter_status.setFont(it); filters.addWidget(self.filter_status); filters.addStretch(1); root.addLayout(filters)

        self.splitter = QSplitter(Qt.Orientation.Horizontal); root.addWidget(self.splitter, 1)
        self.table = QTableWidget(); self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows); self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection); self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.table.setAlternatingRowColors(True); self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self._on_selection_changed); self.table.horizontalHeader().sectionClicked.connect(self._on_header_clicked); self.table.horizontalHeader().sectionResized.connect(self._save_column_widths); self.splitter.addWidget(self.table)
        self.details_panel = QWidget(); dl = QVBoxLayout(self.details_panel); dl.setContentsMargins(8, 0, 0, 0); dh = QLabel("Metadata Details"); df = dh.font(); df.setBold(True); df.setPointSize(max(df.pointSize(), 11)); dh.setFont(df); dl.addWidget(dh)
        self.info = QTextEdit(); self.info.setReadOnly(True); self.info.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth); self._metadata_font = apply_metadata_font(self.info); self.highlighter = MetadataHighlighter(self.info.document()); dl.addWidget(self.info, 1); self.splitter.addWidget(self.details_panel); self.splitter.splitterMoved.connect(lambda *_: self._save_splitter()); self._update_info_style()
        self.status = QLabel("Ready."); sf = self.status.font(); sf.setItalic(True); self.status.setFont(sf); self.status.setContentsMargins(4, 4, 4, 4); root.addWidget(self.status)

    def _setup_shortcuts(self):
        QShortcut(QKeySequence("F3"), self, activated=self.toggle_details)
        QShortcut(QKeySequence("Ctrl+L"), self, activated=self.toggle_orientation)
        QShortcut(QKeySequence("Ctrl+/"), self, activated=self.show_options)
        QShortcut(QKeySequence("Shift+F5"), self, activated=self.refresh_active)

    def _update_mode_actions(self):
        is_fifo = self.inventory == "fifos"
        self.fifo_folder_btn.setVisible(is_fifo and not self._refreshing)
        self.fifo_clear_btn.setVisible(is_fifo and self.fifo_scan_root is not None and not self._refreshing)
        if self.fifo_scan_root is None:
            self.fifo_folder_btn.setToolTip("Explicitly scan a selected directory for named FIFO nodes.")
        else:
            scope = "recursive" if self.fifo_scan_recursive else "selected directory only"
            self.fifo_folder_btn.setToolTip(f"Current FIFO folder scan: {self.fifo_scan_root} ({scope}). Choose another folder.")

    def _view_changed(self, index):
        inv = self.view_combo.itemData(index) if index >= 0 else None
        if inv in MODES:
            self._activate_inventory(str(inv))

    def scan_fifo_folder(self):
        if self.inventory != "fifos" or self._refreshing:
            return
        start = str(self.fifo_scan_root or Path.home())
        chosen = QFileDialog.getExistingDirectory(self, "Scan Folder for FIFOs", start, QFileDialog.Option.ShowDirsOnly)
        if not chosen:
            return
        answer = QMessageBox.question(
            self, "FIFO Folder Scan",
            "Include subdirectories?\n\nYes scans recursively within the selected directory tree, "
            "never follows symlinks, and stays on the starting device.\n\n"
            "No scans only the selected directory.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Cancel:
            return
        self.fifo_scan_root = Path(chosen)
        self.fifo_scan_recursive = answer == QMessageBox.StandardButton.Yes
        self.runtime["fifos"]["selected"] = None
        self._update_mode_actions()
        self.refresh_active()

    def clear_fifo_folder_scan(self):
        if self.inventory != "fifos" or self._refreshing or self.fifo_scan_root is None:
            return
        self.fifo_scan_root = None
        self.fifo_scan_recursive = False
        self.runtime["fifos"]["selected"] = None
        self._update_mode_actions()
        self.refresh_active()

    def _restore_geometry(self):
        self.set_details_orientation(self.details_orientation, persist=False); self.details_panel.setVisible(self.details_visible)
        sizes = self.settings.value(f"splitter/{self.details_orientation}")
        if isinstance(sizes, list) and len(sizes) == 2:
            try: self.splitter.setSizes([int(sizes[0]), int(sizes[1])])
            except Exception: self.splitter.setSizes([650, 520])
        else: self.splitter.setSizes([650, 520])

    def _save_splitter(self): self.settings.setValue(f"splitter/{self.details_orientation}", self.splitter.sizes())

    def _save_column_widths(self, *_):
        if self._configuring or self.table.columnCount() == 0: return
        self.settings.setValue(f"{self.inventory}/column_widths", [self.table.columnWidth(i) for i in range(self.table.columnCount())])

    def _save_runtime(self):
        st = self.runtime[self.inventory]; st["search"] = self.search.text(); st["filter"] = self.filter_combo.currentText(); rec = self.current_record(); st["selected"] = _record_key(rec) if rec else None; st["scroll"] = self.table.verticalScrollBar().value(); self._save_column_widths()

    def _activate_inventory(self, inv: str, initial=False):
        if inv not in MODES: return
        if not initial and inv == self.inventory: return
        if not initial: self._save_runtime()
        self.inventory = inv; self.settings.setValue("inventory", inv); self._configuring = True
        try:
            combo_index = self.view_combo.findData(inv)
            if combo_index >= 0 and combo_index != self.view_combo.currentIndex():
                self.view_combo.blockSignals(True); self.view_combo.setCurrentIndex(combo_index); self.view_combo.blockSignals(False)
            self._configure_columns(); self.search.setText(str(self.runtime[inv]["search"] or "")); self._configure_filter()
        finally: self._configuring = False
        self._update_mode_actions()
        if self.snapshots[inv] is None:
            self.refresh_active(initial=True)
        else:
            self._render()

    def _configure_columns(self):
        defs = COLUMNS[self.inventory]; self.table.clear(); self.table.setColumnCount(len(defs)); self.table.setHorizontalHeaderLabels([c[1] for c in defs])
        widths = self.settings.value(f"{self.inventory}/column_widths")
        for i, col in enumerate(defs):
            w = col[2]
            if isinstance(widths, list) and i < len(widths):
                try: w = int(widths[i])
                except Exception: pass
            self.table.setColumnWidth(i, w)
        key = f"{self.inventory}/hidden_columns"
        if self.settings.contains(key):
            hidden = self.settings.value(key, []); hidden = [hidden] if isinstance(hidden, str) and hidden else (hidden or [])
        else:
            hidden = [cid for cid, _label, _w, _a, visible in defs if not visible]
        self.column_visibility = ColumnVisibilityController(self.table, defs, self.set_status); self.column_visibility.apply_hidden(hidden); self.column_visibility.set_changed_callback(self._columns_changed)

    def _columns_changed(self, hidden):
        self.settings.setValue(f"{self.inventory}/hidden_columns", list(hidden))
        if callable(self._column_callback):
            try: self._column_callback(list(hidden))
            except Exception: pass

    def _snapshot(self): return self.snapshots.get(self.inventory)
    def _records(self): return list(self._snapshot().records) if self._snapshot() else []

    def _configure_filter(self):
        self.filter_combo.blockSignals(True); self.filter_combo.clear(); saved = str(self.runtime[self.inventory]["filter"] or "")
        ff = self.filter_label.font(); ff.setBold(self.inventory != "pipes"); self.filter_label.setFont(ff)
        self.filter_label.setStyleSheet("font-weight: 600;" if self.inventory == "pipes" else "")
        if self.inventory == "pipes":
            self.filter_label.setText("Reference:"); items = ["All Pipes", "Has Readers", "Has Writers", "Read/Write FD", "Multi-process"]
        elif self.inventory == "fifos":
            self.filter_label.setText("Discovery:"); items = ["All FIFOs", "Active", "Dormant", "Filesystem-discovered", "Deleted"]
        elif self.inventory == "unix":
            self.filter_label.setText("Address:"); items = ["All Addresses", "Filesystem", "Abstract", "Unnamed"]
        elif self.inventory == "posix":
            self.filter_label.setText("Attributes:"); items = ["All Queues", "Available", "Access denied", "Unavailable"]
        else:
            self.filter_label.setText("Type:"); items = ["All IPC", "Shared Memory", "Semaphore Set", "Message Queue"]
        self.filter_combo.addItems(items); self.filter_combo.setCurrentText(saved if saved in items else items[0]); self.filter_combo.blockSignals(False)

    def _on_search(self, text):
        if self._configuring: return
        self.runtime[self.inventory]["search"] = text; self._render()

    def _on_filter(self, text):
        if self._configuring: return
        self.runtime[self.inventory]["filter"] = text; self._render()

    def _search_hay(self, rec: Any) -> str:
        d = _display(rec); values = list(d.values())
        if isinstance(rec, (PipeRecord, FIFORecord)):
            values += [f"{r.pid} {r.process} {r.user} {r.fd} {r.access}" for r in rec.refs]
            if isinstance(rec, FIFORecord): values += list(rec.paths)
        elif isinstance(rec, UnixSocketRecord):
            values += [f"{r.pid} {r.process} {r.user} {r.fd}" for r in rec.refs]
        elif isinstance(rec, SysVIPCRecord):
            values += list(rec.fields.values())
        return " ".join(_fmt(v) for v in values).lower()

    def _filter_records(self, records):
        q = self.search.text().strip().lower(); selected = self.filter_combo.currentText(); out = []
        for r in records:
            if self.inventory == "pipes":
                if selected == "Has Readers" and r.readers == 0: continue
                if selected == "Has Writers" and r.writers == 0: continue
                if selected == "Read/Write FD" and r.readwrite == 0: continue
                if selected == "Multi-process" and r.processes < 2: continue
            elif self.inventory == "fifos":
                if selected == "Active" and not r.refs: continue
                if selected == "Dormant" and r.refs: continue
                if selected == "Filesystem-discovered" and not r.filesystem_seen: continue
                if selected == "Deleted" and not r.deleted: continue
            elif self.inventory == "unix":
                if selected not in {"", "All Addresses"} and r.address_kind != selected: continue
            elif self.inventory == "posix":
                if selected == "Available" and r.attr_status != "ok": continue
                if selected == "Access denied" and r.attr_status != "access-denied": continue
                if selected == "Unavailable" and r.attr_status in {"ok", "access-denied"}: continue
            elif self.inventory == "sysv":
                if selected not in {"", "All IPC"} and r.ipc_type != selected: continue
            if q and q not in self._search_hay(r): continue
            out.append(r)
        col, desc = self.sort_state[self.inventory]
        def sk(r):
            v = _display(r).get(col)
            if self.inventory == "sysv" and col == "ipc_type": return (str(v).lower(), r.object_id)
            if v is None: return (1, 0)
            if isinstance(v, bool): return (0, int(v))
            if isinstance(v, (int, float)): return (0, v)
            return (0, str(v).lower())
        try: out.sort(key=sk, reverse=desc)
        except Exception: pass
        return out

    def _on_header_clicked(self, section):
        defs = COLUMNS[self.inventory]
        if not 0 <= section < len(defs): return
        col = defs[section][0]; cur, desc = self.sort_state[self.inventory]; desc = (not desc) if col == cur else False; self.sort_state[self.inventory] = [col, desc]
        self.settings.setValue(f"{self.inventory}/sort_column", col); self.settings.setValue(f"{self.inventory}/sort_desc", desc); self._render()

    def _render(self):
        records = self._records(); visible = self._filter_records(records); self._visible_records = visible; defs = COLUMNS[self.inventory]
        selected_key = self.runtime[self.inventory].get("selected"); selected_row = -1
        self.table.blockSignals(True); self.table.setRowCount(len(visible))
        for row, rec in enumerate(visible):
            if _record_key(rec) == selected_key: selected_row = row
            d = _display(rec)
            for c, (cid, _label, _w, align, _default) in enumerate(defs):
                value = d.get(cid); item = QTableWidgetItem(_fmt(value))
                if c == 0: item.setData(Qt.ItemDataRole.UserRole, rec)
                item.setTextAlignment((Qt.AlignmentFlag.AlignRight if align == "right" else Qt.AlignmentFlag.AlignLeft) | Qt.AlignmentFlag.AlignVCenter); self.table.setItem(row, c, item)
        self.table.blockSignals(False)
        if visible:
            if selected_row < 0: selected_row = 0
            self.table.selectRow(selected_row); self.table.setCurrentCell(selected_row, 0); self.runtime[self.inventory]["selected"] = _record_key(visible[selected_row]); self.table.verticalScrollBar().setValue(int(self.runtime[self.inventory].get("scroll", 0) or 0)); self._show_metadata(visible[selected_row])
        else:
            self.table.clearSelection(); self.info.clear(); self.runtime[self.inventory]["selected"] = None
        self.stats_label.setText(f"{MODE_TITLES[self.inventory]}: {len(records)}"); self.filter_status.setText(f"Showing {len(visible)} of {len(records)}" if len(visible) != len(records) else ""); self._update_status()

    def current_record(self):
        row = self.table.currentRow()
        if row < 0: return None
        item = self.table.item(row, 0); return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _on_selection_changed(self):
        if self.table.signalsBlocked(): return
        rec = self.current_record()
        if rec is None: self.info.clear(); return
        self.runtime[self.inventory]["selected"] = _record_key(rec); self.runtime[self.inventory]["scroll"] = self.table.verticalScrollBar().value(); self._show_metadata(rec)

    def _show_metadata(self, rec: Any):
        snap = self._snapshot(); lines: list[str] = []
        def sec(name):
            if lines and lines[-1] != "": lines.append("")
            lines.append(f"--- {name} ---")
        def kv(k, v): lines.append(f"{k}: {_fmt(v)}")
        acq = snap.acquired_at.strftime("%Y-%m-%d %H:%M:%S %Z") if snap else "Unavailable"

        if isinstance(rec, PipeRecord):
            sec("PIPE"); kv("Handle", rec.handle); kv("Device ID", rec.device_id); kv("Inode", rec.inode)
            sec("OPEN REFERENCES"); kv("Readers", rec.readers); kv("Writers", rec.writers); kv("Read/Write", rec.readwrite); kv("Total References", rec.references); kv("Visible Processes", rec.processes)
            preview = rec.refs[:25]; kv("References Shown", f"{len(preview)} of {len(rec.refs)}")
            for r in preview: lines.append(f"  PID {r.pid} — {r.process} — FD {r.fd} — {r.access}")
            sec("IDENTITY"); kv("Owner UID", rec.owner_uid); kv("Owner", rec.owner); kv("Group GID", rec.group_gid); kv("Group", rec.group); kv("Mode", rec.mode)
            sec("SOURCE"); kv("Discovery", "/proc/<pid>/fd/*"); kv("FD State", "/proc/<pid>/fdinfo/<fd>"); kv("Coverage", "Active anonymous pipes visible through accessible process file descriptors"); kv("IPC Namespace", snap.ipc_namespace if snap else None); kv("Acquired", acq)
        elif isinstance(rec, FIFORecord):
            sec("FIFO"); kv("Path", rec.path); kv("Discovery", rec.discovery); kv("Device ID", rec.device_id); kv("Inode", rec.inode); kv("Deleted", rec.deleted)
            if len(rec.paths) > 1:
                kv("Known Paths", len(rec.paths))
                for path in rec.paths[:25]: lines.append(f"  {path}")
            sec("OPEN REFERENCES"); kv("Readers", rec.readers); kv("Writers", rec.writers); kv("Read/Write", rec.readwrite); kv("Total References", rec.references); kv("Visible Processes", rec.processes)
            preview = rec.refs[:25]; kv("References Shown", f"{len(preview)} of {len(rec.refs)}")
            for r in preview: lines.append(f"  PID {r.pid} — {r.process} — FD {r.fd} — {r.access}")
            sec("IDENTITY"); kv("Owner UID", rec.owner_uid); kv("Owner", rec.owner); kv("Group GID", rec.group_gid); kv("Group", rec.group); kv("Mode", rec.mode); kv("Hard Link Count", rec.hard_links)
            sec("SOURCE"); kv("Open-reference Discovery", "/proc/<pid>/fd/*"); kv("FD State", "/proc/<pid>/fdinfo/<fd>"); kv("Filesystem Discovery", "Explicit selected-directory scan" if rec.filesystem_seen else "Not used for this record");
            if snap and snap.context.get("filesystem_scan"):
                kv("Folder Scan Root", snap.context.get("fifo_scan_root")); kv("Recursive", snap.context.get("fifo_scan_recursive")); kv("Folder Scan State", snap.context.get("fifo_scan_status"))
            kv("Coverage", "Active named FIFOs plus explicitly scanned filesystem scope"); kv("IPC Namespace", snap.ipc_namespace if snap else None); kv("Acquired", acq)
        elif isinstance(rec, UnixSocketRecord):
            sec("SOCKET"); kv("Name / Path", rec.name); kv("Address Kind", rec.address_kind); kv("Type", rec.socket_type); kv("State", rec.state); kv("Inode", rec.inode); kv("Protocol", rec.protocol); kv("Flags", f"0x{rec.flags:x}"); kv("Reference Count", rec.refcount); kv("Raw Type", rec.raw_type); kv("Raw State", rec.raw_state)
            sec("VISIBLE PROCESS REFERENCES"); kv("Processes", rec.processes); kv("Open FDs", rec.visible_fds); preview = rec.refs[:25]; kv("References Shown", f"{len(preview)} of {len(rec.refs)}")
            for r in preview: lines.append(f"  PID {r.pid} — {r.process} — FD {r.fd}")
            sec("SOURCE"); kv("Socket Inventory", "/proc/net/unix"); kv("Process Correlation", "/proc/<pid>/fd/*"); kv("Network Namespace", snap.net_namespace if snap else None); kv("Acquired", acq)
        elif isinstance(rec, PosixQueueRecord):
            sec("QUEUE"); kv("Name", rec.name); kv("Current Messages", rec.current_messages); kv("Maximum Messages", rec.max_messages); kv("Message Size", rec.message_size); kv("Flags", rec.flags); kv("Attribute State", rec.attr_status)
            if rec.current_messages is not None and rec.message_size is not None: kv("Current Payload Capacity", rec.current_messages * rec.message_size)
            if rec.max_messages is not None and rec.message_size is not None: kv("Maximum Payload Capacity", rec.max_messages * rec.message_size)
            if rec.qsize_bytes is not None: kv("Current Queue Payload Bytes", rec.qsize_bytes)
            sec("OWNERSHIP"); kv("Owner UID", rec.owner_uid); kv("Owner", rec.owner); kv("Group GID", rec.group_gid); kv("Group", rec.group); kv("Mode", rec.mode)
            sec("NOTIFICATION"); kv("Notification Method", rec.notification_method); kv("Signal", rec.notification_signal); kv("Notification PID", rec.notification_pid)
            sec("SOURCE"); kv("Discovery", "/dev/mqueue"); kv("Attributes", "mq_getattr()"); kv("IPC Namespace", snap.ipc_namespace if snap else None); kv("Acquired", acq)
        elif isinstance(rec, SysVIPCRecord):
            f = rec.fields
            if rec.ipc_type == "Shared Memory":
                sec("SHARED MEMORY"); kv("Key", rec.key_value); kv("Shared Memory ID", rec.object_id); kv("Permissions", rec.permissions); kv("Size", f.get("size")); kv("Attached Processes", f.get("nattch")); kv("Creator PID", f.get("cpid")); kv("Last Operation PID", f.get("lpid")); kv("Resident Bytes", f.get("rss")); kv("Swapped Bytes", f.get("swap"))
            elif rec.ipc_type == "Semaphore Set":
                sec("SEMAPHORE SET"); kv("Key", rec.key_value); kv("Semaphore ID", rec.object_id); kv("Permissions", rec.permissions); kv("Semaphore Count", f.get("nsems"))
            else:
                sec("MESSAGE QUEUE"); kv("Key", rec.key_value); kv("Message Queue ID", rec.object_id); kv("Permissions", rec.permissions); kv("Current Bytes", f.get("cbytes")); kv("Current Messages", f.get("qnum")); kv("Last Sender PID", f.get("lspid")); kv("Last Receiver PID", f.get("lrpid"))
            sec("OWNERSHIP"); kv("UID", rec.uid); kv("User", rec.user); kv("GID", rec.gid); kv("Group", rec.group); kv("Creator UID", rec.cuid); kv("Creator User", rec.creator_user); kv("Creator GID", rec.cgid); kv("Creator Group", rec.creator_group)
            sec("TIMESTAMPS")
            if rec.ipc_type == "Shared Memory": kv("Last Attach", f.get("atime")); kv("Last Detach", f.get("dtime")); kv("Last Change", f.get("ctime"))
            elif rec.ipc_type == "Semaphore Set": kv("Last Operation", f.get("otime")); kv("Last Change", f.get("ctime"))
            else: kv("Last Send", f.get("stime")); kv("Last Receive", f.get("rtime")); kv("Last Change", f.get("ctime"))
            sec("SOURCE"); source = {"Shared Memory": "/proc/sysvipc/shm", "Semaphore Set": "/proc/sysvipc/sem", "Message Queue": "/proc/sysvipc/msg"}[rec.ipc_type]; kv("Inventory", source); kv("IPC Namespace", snap.ipc_namespace if snap else None); kv("Acquired", acq)
        self.clear_info()
        self.append_info("\n".join(lines))

    def refresh_active(self, initial=False):
        if self._refreshing: return
        if not initial: self._save_runtime()
        self._refreshing = True; self._update_mode_actions(); self.set_status(f"Refreshing {MODE_TITLES[self.inventory]} inventory…"); QApplication.processEvents()
        try:
            if self.inventory == "fifos":
                snap = self.provider.scan(self.inventory, fifo_scan_root=self.fifo_scan_root, fifo_recursive=self.fifo_scan_recursive)
            else:
                snap = self.provider.scan(self.inventory)
        except Exception as exc:
            QMessageBox.warning(self, "IPC Inspector", f"Could not refresh {MODE_TITLES[self.inventory]} inventory:\n\n{exc}"); self.set_status(f"{MODE_TITLES[self.inventory]} inventory could not be read: {exc}"); return
        finally:
            self._refreshing = False; self._update_mode_actions()
        self.snapshots[self.inventory] = snap; self._configuring = True
        try: self._configure_filter()
        finally: self._configuring = False
        self._render()

    def _update_status(self):
        snap = self._snapshot(); records = self._records(); visible = self._visible_records
        if snap is None: self.set_status("Not yet acquired."); return
        if snap.source_status != "ok":
            self.set_status(snap.source_message or snap.source_status); return
        base = f"{len(records)} {MODE_TITLES[self.inventory].lower()}"
        if len(visible) != len(records): base = f"{len(visible)} of {len(records)} {MODE_TITLES[self.inventory].lower()}"
        c = snap.counters
        extras = []
        if self.inventory in {"pipes", "fifos", "unix"}:
            if c.get("inaccessible_processes", 0): extras.append(f"{c['inaccessible_processes']} processes inaccessible")
            if c.get("vanished_processes", 0): extras.append(f"{c['vanished_processes']} processes vanished")
            if c.get("fd_inaccessible", 0): extras.append(f"{c['fd_inaccessible']} FDs inaccessible")
            if c.get("fd_races", 0): extras.append(f"{c['fd_races']} FD races")
            if c.get("malformed_rows", 0): extras.append(f"{c['malformed_rows']} malformed rows")
            if self.inventory == "fifos" and snap.context.get("filesystem_scan"):
                root = snap.context.get("fifo_scan_root")
                mode = "recursive" if snap.context.get("fifo_scan_recursive") else "directory only"
                extras.append(f"folder scan {root} ({mode})")
                if c.get("fs_fifo_nodes", 0) or c.get("fs_entries_seen", 0) == 0: extras.append(f"{c.get('fs_fifo_nodes', 0)} FIFO nodes found in folder scan")
                if c.get("fs_inaccessible", 0): extras.append(f"{c['fs_inaccessible']} filesystem entries/directories inaccessible")
                if c.get("fs_vanished", 0): extras.append(f"{c['fs_vanished']} filesystem entries vanished")
                if c.get("fs_errors", 0): extras.append(f"{c['fs_errors']} filesystem read errors")
                if c.get("fs_device_boundaries", 0): extras.append(f"{c['fs_device_boundaries']} device boundaries not crossed")
                if snap.context.get("fifo_scan_status") != "ok": extras.append(f"folder scan {snap.context.get('fifo_scan_status')}")
        elif self.inventory == "posix":
            if c.get("access_denied", 0): extras.append(f"{c['access_denied']} attribute reads denied")
            if c.get("vanished", 0): extras.append(f"{c['vanished']} queues vanished")
            if c.get("read_errors", 0): extras.append(f"{c['read_errors']} attribute read errors")
        else:
            if c.get("malformed_rows", 0): extras.append(f"{c['malformed_rows']} malformed rows")
            if c.get("unavailable_sources", 0): extras.append(f"{c['unavailable_sources']} sources unavailable")
            if c.get("access_denied_sources", 0): extras.append(f"{c['access_denied_sources']} sources access denied")
        if extras: base += "; " + "; ".join(extras)
        self.set_status(base)

    def show_options(self): IPCOptionsDialog(self).exec()
    def set_status(self, text): self.status.setText(str(text))
    def toggle_details(self): self.details_visible = not self.details_panel.isVisible(); self.details_panel.setVisible(self.details_visible); self.settings.setValue("details_visible", self.details_visible)
    def toggle_orientation(self): self.set_details_orientation("vertical" if self.details_orientation == "horizontal" else "horizontal", persist=True)

    def set_details_orientation(self, orientation, persist=True):
        orientation = str(orientation).lower()
        if orientation not in {"horizontal", "vertical"}: return
        if hasattr(self, "splitter") and self.details_orientation != orientation: self._save_splitter()
        self.details_orientation = orientation
        if hasattr(self, "splitter"):
            details_panel = self.splitter.widget(1)
            details_layout = details_panel.layout() if details_panel is not None else None
            if orientation == "vertical":
                self.splitter.setOrientation(Qt.Orientation.Vertical)
                if details_layout is not None: details_layout.setContentsMargins(0, 8, 0, 0)
            else:
                self.splitter.setOrientation(Qt.Orientation.Horizontal)
                if details_layout is not None: details_layout.setContentsMargins(8, 0, 0, 0)
            sizes = self.settings.value(f"splitter/{orientation}")
            if isinstance(sizes, list) and len(sizes) == 2:
                try: self.splitter.setSizes([int(sizes[0]), int(sizes[1])])
                except Exception: self.splitter.setSizes([650, 520])
            else: self.splitter.setSizes([650, 520])
        if persist: self.settings.setValue("details_orientation", orientation)

    def _update_info_style(self):
        self.info.setStyleSheet("QTextEdit { " + f"background:{self._text_bg}; color:{self._text_fg}; border:1px solid #666; {metadata_font_qss(self._metadata_font)} " + "}"); self.highlighter.set_colors(self._key_color, self._value_color, self._heading_color)

    def clear_info(self):
        self.info.clear()

    def append_info(self, text, style="value"):
        cursor = self.info.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(str(text))
        self.info.setTextCursor(cursor)

    def apply_host_settings(self, settings=None, column_visibility_callback=None):
        settings = settings or {}; self._metadata_font = apply_metadata_font(self.info, settings.get("metadata_font", "")); self._update_info_style(); self._column_callback = column_visibility_callback
        hidden = settings.get("hidden_columns")
        if hidden is not None and hasattr(self, "column_visibility"): self.column_visibility.apply_hidden(hidden)

    def set_theme_colors(self, text_bg, text_fg, key_fg, value_fg, status_bg, status_fg):
        self._text_bg = text_bg; self._text_fg = text_fg; self._key_color = QColor(key_fg); self._value_color = QColor(value_fg); self._heading_color = QColor(text_fg); self._update_info_style(); self.status.setStyleSheet(f"QLabel {{ background:{status_bg}; color:{status_fg}; padding:4px; }}")

    def get_export_records(self): return list(self._visible_records)

    def export_active_inventory(self):
        records = list(self._visible_records)
        if not records:
            QMessageBox.information(self, "Export", "There are no visible records to export."); return
        defs = COLUMNS[self.inventory]; hidden = set(self.column_visibility.hidden_columns()) if hasattr(self, "column_visibility") else set(); export_columns = [c for c in defs if c[0] not in hidden]; display = []
        for r in records:
            d = _display(r); display.append({c[0]: d.get(c[0], "") for c in export_columns})
        path = export_records_dialog(self, f"IPC Inspector — {MODE_TITLES[self.inventory]}", display, columns=export_columns)
        if path is not None: self.set_status(f"Exported {len(display)} records to {path}")

    def export_current_data(self): self.export_active_inventory()


def create_applet(parent=None): return IPCInspectorTab(parent)


def run_standalone():
    import sys
    app = QApplication.instance() or QApplication(sys.argv); app.setApplicationName(APPLET_NAME); app.setOrganizationName("brunonlinespace"); app.setStyleSheet(STANDALONE_STYLESHEET)
    window = QMainWindow(); window.setWindowTitle(f"{APPLET_NAME} {APPLET_VERSION} — LinSpectacles Applet"); icon_path = Path(__file__).resolve().parent / "icon.png"
    if icon_path.is_file():
        from PyQt6.QtGui import QIcon
        window.setWindowIcon(QIcon(str(icon_path)))
    window.setCentralWidget(IPCInspectorTab()); window.resize(1220, 780); window.show(); return app.exec()


if __name__ == "__main__": raise SystemExit(run_standalone())
